// SPDX-License-Identifier: GPL-2.0-only
/*
 * nnp_fpga_accel.c — Zero-Copy 1 MiB Cached mmap Arena & Direct XMAC0 IDM
 * Fastpath Driver (/dev/zte-fpga-crypto) inside nnp.ko.
 *
 * Eliminates AF_PACKET syscalls, sk_buff alloc/free, copy_from/to_user,
 * qdisc locks, per-packet dma_map/unmap, and 150us NAPI softirq coalescing.
 * Every function strictly < 512B AArch64 stack frame (-Wframe-larger-than=512).
 */
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/errno.h>
#include <linux/etherdevice.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/preempt.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>

#include "nnp_kmod.h"
#include "nnp_fpga_accel.h"

#define FPGA_ETH_P_DATA		0x88b5U
#define FPGA_ETH_P_CTRL		0x88b6U
#define FPGA_WIRE_MAGIC		0xf701U
#define FPGA_CTRL_OP_READ	0x01U
#define FPGA_CTRL_OP_WRITE	0x02U

#define FPGA_REG_MAGIC_VER	0x0000U
#define FPGA_REG_CRYPTO_CAP	0x0030U
#define FPGA_REG_KEY_BASE	0x0100U
#define FPGA_REG_KEY_META	0x0120U

#define FPGA_MAGIC_VER_M3	0xa7e50003U
#define FPGA_MAGIC_VER_M4	0xa7e50004U

#define FPGA_MIN_FRAME_LEN	60U
#define FPGA_MAX_FRAME_LEN	1966U
#define FPGA_TX_BUF_BYTES	2048U
#define FPGA_TX_WIN_MAX		8U
#define FPGA_TX_POOL_COUNT	10U /* 0..7 data window, 8 ctrl, 9 spare */
#define FPGA_FRAG_STRIDE	1792U /* 28 x 64B: exact AES-GCM & ChaCha20 multiple */

static const u8 fpga_dst_mac[ETH_ALEN] = { 0x02, 0xa7, 0xe5, 0x00, 0x00, 0x01 };
static const u8 fpga_krn_mac[ETH_ALEN] = { 0x02, 0xa7, 0xe5, 0x7f, 0x00, 0x01 };

struct nnp_fpga_win_slot {
	u16  batch_id;
	u16  req_len;
	u16  first_job;
	u8   job_cnt;
	bool is_frag;
	u16  frag_aad_len;
	u16  frag_off;
	u16  frag_len;
	bool is_last_frag;
};

struct nnp_fpga_accel_state {
	struct nnp_kmod_priv *vpriv;
	struct miscdevice miscdev;
	bool misc_registered;

	void *arena;
	u8 *cont_buf;
	u8 *tx_buf[FPGA_TX_POOL_COUNT];
	dma_addr_t tx_dma[FPGA_TX_POOL_COUNT];

	struct mutex hw_lock;
	spinlock_t rx_lock;
	struct completion win_done;
	struct completion ctrl_done;

	bool probed;
	u32  magic_ver;
	u32  crypto_cap;
	u32  ring_window;
	u32  max_record_bytes;
	u16  next_seq;

	bool ctrl_armed;
	u16  ctrl_want_addr;
	u32  ctrl_rx_val;

	bool win_armed;
	u8   win_count;
	u32  win_pending_mask;
	struct nnp_fpga_win_slot win[FPGA_TX_WIN_MAX];
	struct zte_fpga_job_desc jobs[ZTE_FPGA_MAX_BATCH_JOBS];

	atomic64_t tx_frames;
	atomic64_t rx_frames;
	atomic64_t batch_calls;
	atomic64_t total_jobs;
	atomic64_t total_bytes;
	atomic64_t timeouts;
};

static struct nnp_fpga_accel_state *g_fpga_accel;

static inline u16 fpga_job_wire_len(u16 aad_len, u16 data_len)
{
	u16 pad = (u16)((0U - ((u32)aad_len + (u32)data_len)) & 7U);

	return (u16)(24U + aad_len + data_len + 16U + pad);
}

bool nnp_fpga_fast_rx(struct nnp_kmod_priv *vpriv, const void *data, u16 len)
{
	struct nnp_fpga_accel_state *accel = READ_ONCE(g_fpga_accel);
	const u8 *rx = (const u8 *)data;
	u16 et, magic;

	if (unlikely(!accel || accel->vpriv != vpriv || len < 22U))
		return false;

	et = get_unaligned_be16(rx + 12);
	if (et != FPGA_ETH_P_DATA && et != FPGA_ETH_P_CTRL)
		return false;

	magic = get_unaligned_be16(rx + 14);
	if (magic != FPGA_WIRE_MAGIC)
		return false;

	if (et == FPGA_ETH_P_CTRL) {
		u16 raddr;

		if (len < 24U || !(rx[16] & 0x80U) ||
		    !ether_addr_equal(rx, fpga_krn_mac))
			return false;

		raddr = get_unaligned_be16(rx + 18);
		spin_lock(&accel->rx_lock);
		if (accel->ctrl_armed && raddr == accel->ctrl_want_addr) {
			accel->ctrl_rx_val = get_unaligned_be32(rx + 20);
			accel->ctrl_armed = false;
			complete(&accel->ctrl_done);
		}
		spin_unlock(&accel->rx_lock);
		atomic64_inc(&accel->rx_frames);
		return true;
	}

	/* 0x88B5 Mode B fastpath frames carry batch_id 0xA000..0xAFFF */
	if (!(rx[19] & 0x80U) || ((rx[16] & 0xf0U) != 0xa0U))
		return false;

	spin_lock(&accel->rx_lock);
	if (accel->win_armed && accel->win_pending_mask != 0U) {
		u16 bid = get_unaligned_be16(rx + 16);
		u8 w;

		for (w = 0U; w < accel->win_count; ++w) {
			struct nnp_fpga_win_slot *ws;
			u8 *arena;

			if (!(accel->win_pending_mask & BIT(w)))
				continue;
			ws = &accel->win[w];
			if (ws->batch_id != bid)
				continue;

			arena = (u8 *)accel->arena;
			if (len >= ws->req_len && rx[18] == ws->job_cnt) {
				if (ws->is_frag) {
					struct zte_fpga_job_desc *j =
						&accel->jobs[ws->first_job];
					u16 wlen = fpga_job_wire_len(
						ws->frag_aad_len, ws->frag_len);

					if (22U + wlen <= len) {
						u8 st = rx[22U + 3U];
						u32 doff = 22U + 24U + ws->frag_aad_len;

						if (st == 0U && j->status == 0U) {
							memcpy(accel->cont_buf + ws->frag_off,
							       rx + doff, ws->frag_len);
							if (ws->is_last_frag && !j->decrypt)
								memcpy(j->tag,
								       rx + doff + ws->frag_len,
								       16U);
						} else if (j->status == 0U) {
							j->status = st ? st : 1U;
						}
					} else if (j->status == 0U) {
						j->status = 0xfeU;
					}
				} else {
					u32 off = 22U;
					u8 k;

					for (k = 0U; k < ws->job_cnt; ++k) {
						struct zte_fpga_job_desc *j =
							&accel->jobs[ws->first_job + k];
						u16 wlen = fpga_job_wire_len(
							j->aad_len, j->data_len);

						if (off + wlen > len) {
							j->status = 0xfeU;
							break;
						}
						j->status = rx[off + 3U];
						if (j->status == 0U) {
							u32 doff = off + 24U + j->aad_len;

							if (j->data_len > 0U)
								memcpy(arena + j->out_off,
								       rx + doff, j->data_len);
							if (!j->decrypt)
								memcpy(j->tag,
								       rx + doff + j->data_len,
								       16U);
						} else if (j->decrypt && j->data_len > 0U) {
							memset(arena + j->out_off, 0,
							       j->data_len);
						}
						off += wlen;
					}
				}
			}

			accel->win_pending_mask &= ~BIT(w);
			if (accel->win_pending_mask == 0U) {
				accel->win_armed = false;
				complete(&accel->win_done);
			}
			break;
		}
	}
	spin_unlock(&accel->rx_lock);
	atomic64_inc(&accel->rx_frames);
	return true;
}

static int nnp_fpga_ctrl_op_locked(struct nnp_fpga_accel_state *accel,
				   u8 op, u16 addr, u32 wval, u32 *out_val)
{
	struct nnp_priv *priv = &accel->vpriv->base;
	u8 *buf = accel->tx_buf[8];
	unsigned int us, ms;
	int err;

	if (unlikely(!priv->hw_ready || !priv->comp_own_xmac))
		return -ENETDOWN;

	memset(buf, 0, FPGA_MIN_FRAME_LEN);
	memcpy(buf, fpga_dst_mac, ETH_ALEN);
	memcpy(buf + ETH_ALEN, fpga_krn_mac, ETH_ALEN);
	put_unaligned_be16(FPGA_ETH_P_CTRL, buf + 12);
	put_unaligned_be16(FPGA_WIRE_MAGIC, buf + 14);
	buf[16] = op;
	put_unaligned_be16(addr, buf + 18);
	put_unaligned_be32(wval, buf + 20);

	spin_lock_bh(&accel->rx_lock);
	reinit_completion(&accel->ctrl_done);
	accel->ctrl_want_addr = addr;
	accel->ctrl_rx_val = 0U;
	accel->ctrl_armed = true;
	spin_unlock_bh(&accel->rx_lock);

	dma_sync_single_for_device(priv->dev, accel->tx_dma[8],
				   FPGA_MIN_FRAME_LEN, DMA_TO_DEVICE);
	{
		unsigned int tries;
		for (tries = 0U; tries < 400U; ++tries) {
			err = nnp_fpga_xmit_raw_dma(priv, accel->tx_dma[8], FPGA_MIN_FRAME_LEN, false);
			if (likely(err != -EBUSY))
				break;
			nnp_fpga_kick_rx_poll(accel->vpriv);
			udelay(2);
		}
	}
	if (err) {
		spin_lock_bh(&accel->rx_lock);
		accel->ctrl_armed = false;
		spin_unlock_bh(&accel->rx_lock);
		return err;
	}
	atomic64_inc(&accel->tx_frames);

	for (us = 0U; us < 180U; us += 3U) {
		nnp_fpga_kick_rx_poll(accel->vpriv);
		if (!READ_ONCE(accel->ctrl_armed)) {
			if (out_val)
				*out_val = READ_ONCE(accel->ctrl_rx_val);
			return 0;
		}
		udelay(3);
	}

	for (ms = 0U; ms < 15U; ++ms) {
		unsigned long tmo = usecs_to_jiffies(1000U);

		if (!tmo)
			tmo = 1UL;
		nnp_fpga_kick_rx_poll(accel->vpriv);
		if (wait_for_completion_timeout(&accel->ctrl_done, tmo) > 0 ||
		    !READ_ONCE(accel->ctrl_armed)) {
			if (out_val)
				*out_val = READ_ONCE(accel->ctrl_rx_val);
			return 0;
		}
	}

	spin_lock_bh(&accel->rx_lock);
	accel->ctrl_armed = false;
	spin_unlock_bh(&accel->rx_lock);
	atomic64_inc(&accel->timeouts);
	accel->probed = false;
	return -ETIMEDOUT;
}

static int nnp_fpga_ensure_probed_locked(struct nnp_fpga_accel_state *accel)
{
	u32 ver = 0U, cap = 0U;
	int err;

	if (likely(accel->probed))
		return 0;

	err = nnp_fpga_ctrl_op_locked(accel, FPGA_CTRL_OP_READ,
				      FPGA_REG_MAGIC_VER, 0U, &ver);
	if (err)
		return err;
	if (ver != FPGA_MAGIC_VER_M3 && ver != FPGA_MAGIC_VER_M4)
		return -ENODEV;

	err = nnp_fpga_ctrl_op_locked(accel, FPGA_CTRL_OP_READ,
				      FPGA_REG_CRYPTO_CAP, 0U, &cap);
	if (err || cap == 0U)
		return err ? err : -ENODEV;

	accel->magic_ver = ver;
	accel->crypto_cap = cap;
	accel->ring_window = (cap & ZTE_FPGA_CAP_MB_RING8) ? 8U : 4U;
	accel->max_record_bytes = (cap & ZTE_FPGA_CAP_MB_CONT64K) ? 65535U : 1840U;
	accel->probed = true;
	return 0;
}

static void nnp_fpga_init_batch_hdr(u8 *dst, u16 batch_id, u8 job_cnt)
{
	memcpy(dst, fpga_dst_mac, ETH_ALEN);
	memcpy(dst + ETH_ALEN, fpga_krn_mac, ETH_ALEN);
	put_unaligned_be16(FPGA_ETH_P_DATA, dst + 12);
	put_unaligned_be16(FPGA_WIRE_MAGIC, dst + 14);
	put_unaligned_be16(batch_id, dst + 16);
	dst[18] = job_cnt;
	dst[19] = 0U;
	dst[20] = 0U;
	dst[21] = 0U;
}

static u16 nnp_fpga_append_wire_job(u8 *dst, u16 off, u16 key_id, u8 op_alg,
				    const u8 nonce[12], u32 ctx,
				    const u8 *aad, u16 aad_len,
				    const u8 *data, u16 data_len,
				    const u8 *exp_tag)
{
	u16 pad = (u16)((0U - ((u32)aad_len + (u32)data_len)) & 7U);

	put_unaligned_be16(key_id, dst + off);
	dst[off + 2U] = op_alg;
	dst[off + 3U] = 0U;
	put_unaligned_be16(aad_len, dst + off + 4U);
	put_unaligned_be16(data_len, dst + off + 6U);
	memcpy(dst + off + 8U, nonce, 12U);
	put_unaligned_be32(ctx, dst + off + 20U);
	off += 24U;

	if (aad_len > 0U) {
		memcpy(dst + off, aad, aad_len);
		off += aad_len;
	}
	if (data_len > 0U) {
		memcpy(dst + off, data, data_len);
		off += data_len;
	}
	if (exp_tag)
		memcpy(dst + off, exp_tag, 16U);
	else
		memset(dst + off, 0, 16U);
	off += 16U;

	if (pad > 0U) {
		memset(dst + off, 0, pad);
		off += pad;
	}
	return off;
}

static int nnp_fpga_flush_window_locked(struct nnp_fpga_accel_state *accel,
					u8 win_cnt, bool *cont_pinned)
{
	struct nnp_priv *priv = &accel->vpriv->base;
	bool leaves_cont_open;
	unsigned int us, ms;
	u8 w;

	if (win_cnt == 0U)
		return 0;
	if (unlikely(!priv->hw_ready || !priv->comp_own_xmac)) {
		if (*cont_pinned) {
			preempt_enable();
			*cont_pinned = false;
		}
		return -ENETDOWN;
	}

	leaves_cont_open = accel->win[win_cnt - 1U].is_frag &&
			   !accel->win[win_cnt - 1U].is_last_frag;

	for (w = 0U; w < win_cnt; ++w) {
		u8 *buf = accel->tx_buf[w];
		u16 flen = accel->win[w].req_len;

		buf[18] = accel->win[w].job_cnt;
		if (flen < FPGA_MIN_FRAME_LEN) {
			memset(buf + flen, 0, FPGA_MIN_FRAME_LEN - flen);
			flen = FPGA_MIN_FRAME_LEN;
			accel->win[w].req_len = flen;
		}
		dma_sync_single_for_device(priv->dev, accel->tx_dma[w],
					   flen, DMA_TO_DEVICE);
	}

	if (leaves_cont_open && !*cont_pinned) {
		preempt_disable();
		*cont_pinned = true;
	}

	spin_lock_bh(&accel->rx_lock);
	reinit_completion(&accel->win_done);
	accel->win_count = win_cnt;
	accel->win_pending_mask = (1U << win_cnt) - 1U;
	accel->win_armed = true;
	spin_unlock_bh(&accel->rx_lock);

	for (w = 0U; w < win_cnt; ++w) {
		bool sync_frag = accel->win[w].is_frag &&
				 (!accel->win[w].is_last_frag || (w + 1U) < win_cnt);
		unsigned int tries;
		int err = -EBUSY;

		for (tries = 0U; tries < 400U; ++tries) {
			err = nnp_fpga_xmit_raw_dma(priv, accel->tx_dma[w],
						    accel->win[w].req_len, sync_frag);
			if (likely(err != -EBUSY))
				break;
			nnp_fpga_kick_rx_poll(accel->vpriv);
			udelay(2);
		}
		if (unlikely(err)) {
			spin_lock_bh(&accel->rx_lock);
			accel->win_armed = false;
			accel->win_pending_mask = 0U;
			spin_unlock_bh(&accel->rx_lock);
			if (*cont_pinned) {
				preempt_enable();
				*cont_pinned = false;
			}
			return err;
		}
		atomic64_inc(&accel->tx_frames);
	}

	if (!leaves_cont_open && *cont_pinned) {
		preempt_enable();
		*cont_pinned = false;
	}

	for (us = 0U; us < 2000U; us += 2U) {
		nnp_fpga_kick_rx_poll(accel->vpriv);
		if (!READ_ONCE(accel->win_armed))
			return 0;
		udelay(2);
	}

	if (*cont_pinned) {
		preempt_enable();
		*cont_pinned = false;
	}

	for (ms = 0U; ms < 25U; ++ms) {
		unsigned long tmo = usecs_to_jiffies(1000U);

		if (!tmo)
			tmo = 1UL;
		nnp_fpga_kick_rx_poll(accel->vpriv);
		if (wait_for_completion_timeout(&accel->win_done, tmo) > 0 ||
		    !READ_ONCE(accel->win_armed))
			return 0;
	}

	spin_lock_bh(&accel->rx_lock);
	accel->win_armed = false;
	accel->win_pending_mask = 0U;
	spin_unlock_bh(&accel->rx_lock);
	atomic64_inc(&accel->timeouts);
	accel->probed = false;
	return -ETIMEDOUT;
}

static u16 nnp_fpga_alloc_bid_locked(struct nnp_fpga_accel_state *accel)
{
	u16 s = accel->next_seq;

	accel->next_seq = (s + 1U) & 0x0fffU;
	return (u16)(0xa000U | s);
}

static int nnp_fpga_submit_batch_locked(struct nnp_fpga_accel_state *accel,
					u32 num_jobs)
{
	u8 *arena = (u8 *)accel->arena;
	u8 win_max = (u8)accel->ring_window;
	u8 w = 0U;
	bool pack_open = false;
	bool cont_pinned = false;
	u16 pack_off = 0U;
	u64 batch_bytes = 0ULL;
	u32 i;
	int err;

	if (win_max == 0U || win_max > FPGA_TX_WIN_MAX)
		win_max = 4U;

	for (i = 0U; i < num_jobs; ++i) {
		struct zte_fpga_job_desc *j = &accel->jobs[i];

		j->status = 0U;
		batch_bytes += j->data_len;

		if (j->data_len <= 1840U &&
		    ((u32)j->aad_len + (u32)j->data_len) <= 1880U) {
			u16 wlen = fpga_job_wire_len(j->aad_len, j->data_len);
			u8 op = (j->alg & 0x0fU) | (j->decrypt ? 0x80U : 0x00U);

			if (pack_open &&
			    (accel->win[w].job_cnt >= 32U ||
			     (u32)pack_off + (u32)wlen > FPGA_MAX_FRAME_LEN)) {
				accel->win[w].req_len = pack_off;
				pack_open = false;
				w++;
				if (w >= win_max) {
					err = nnp_fpga_flush_window_locked(accel, w, &cont_pinned);
					if (err)
						return err;
					w = 0U;
				}
			}
			if (!pack_open) {
				u16 bid = nnp_fpga_alloc_bid_locked(accel);

				nnp_fpga_init_batch_hdr(accel->tx_buf[w], bid, 0U);
				memset(&accel->win[w], 0, sizeof(accel->win[w]));
				accel->win[w].batch_id = bid;
				accel->win[w].first_job = (u16)i;
				accel->win[w].is_frag = false;
				pack_off = 22U;
				pack_open = true;
			}

			pack_off = nnp_fpga_append_wire_job(
				accel->tx_buf[w], pack_off, j->key_id, op,
				j->nonce, i, arena + j->aad_off, j->aad_len,
				arena + j->in_off, j->data_len,
				j->decrypt ? j->tag : NULL);
			accel->win[w].job_cnt++;
			accel->win[w].req_len = pack_off;
		} else {
			/* Multi-frame record continuation (FIRST / CONT / LAST)
			 * Staged into accel->cont_buf so arena + j->in_off remains
			 * pristine until the entire record completes with status == 0.
			 */
			u16 first_cap = (u16)min_t(u32, FPGA_FRAG_STRIDE,
						   (1880U - j->aad_len) & ~63U);
			unsigned int attempt;

			if (!(accel->crypto_cap & ZTE_FPGA_CAP_MB_CONT64K) ||
			    first_cap == 0U || j->data_len <= first_cap)
				{ if (cont_pinned) preempt_enable(); return -EMSGSIZE; }

			if (pack_open) {
				accel->win[w].req_len = pack_off;
				pack_open = false;
				w++;
			}
			if (w > 0U) {
				err = nnp_fpga_flush_window_locked(accel, w, &cont_pinned);
				if (err)
					return err;
				w = 0U;
			}

			for (attempt = 0U; attempt < 3U; ++attempt) {
				u16 off = 0U;

				j->status = 0U;
				while (off < j->data_len) {
					bool is_first = (off == 0U);
					u16 rem = j->data_len - off;
					u16 flen = is_first ? first_cap :
						   ((rem > FPGA_FRAG_STRIDE) ?
						    FPGA_FRAG_STRIDE : rem);
					bool is_last = ((u32)off + (u32)flen == j->data_len);
					u8 cflags = is_first ? 0x20U :
						    (is_last ? 0x40U : 0x60U);
					u8 op = (j->decrypt ? 0x80U : 0x00U) |
						cflags | (j->alg & 0x0fU);
					u16 faad = is_first ? j->aad_len : 0U;
					u32 ctx = is_first ?
						  (((u32)j->data_len << 16) | (i & 0xffffU)) : i;
					u16 bid = nnp_fpga_alloc_bid_locked(accel);
					u16 end_off;

					nnp_fpga_init_batch_hdr(accel->tx_buf[w], bid, 1U);
					end_off = nnp_fpga_append_wire_job(
						accel->tx_buf[w], 22U, j->key_id, op,
						j->nonce, ctx,
						is_first ? (arena + j->aad_off) : NULL, faad,
						arena + j->in_off + off, flen,
						(is_first && j->decrypt) ? j->tag : NULL);

					memset(&accel->win[w], 0, sizeof(accel->win[w]));
					accel->win[w].batch_id = bid;
					accel->win[w].req_len = end_off;
					accel->win[w].first_job = (u16)i;
					accel->win[w].job_cnt = 1U;
					accel->win[w].is_frag = true;
					accel->win[w].frag_aad_len = faad;
					accel->win[w].frag_off = off;
					accel->win[w].frag_len = flen;
					accel->win[w].is_last_frag = is_last;

					off += flen;
					w++;
					if (w >= win_max) {
						err = nnp_fpga_flush_window_locked(accel, w, &cont_pinned);
						if (err)
							return err;
						w = 0U;
					}
				}
				if (w > 0U) {
					err = nnp_fpga_flush_window_locked(accel, w, &cont_pinned);
					if (err)
						return err;
					w = 0U;
				}
				if (likely(j->status != 2U))
					break;
			}
			if (likely(j->status == 0U)) {
				if (j->data_len > 0U)
					memcpy(arena + j->out_off, accel->cont_buf, j->data_len);
			} else if (j->decrypt && j->data_len > 0U) {
				memset(arena + j->out_off, 0, j->data_len);
			}
		}
	}

	if (pack_open) {
		accel->win[w].req_len = pack_off;
		w++;
	}
	if (w > 0U) {
		err = nnp_fpga_flush_window_locked(accel, w, &cont_pinned);
		if (err)
			return err;
	}

	atomic64_inc(&accel->batch_calls);
	atomic64_add(num_jobs, &accel->total_jobs);
	atomic64_add(batch_bytes, &accel->total_bytes);
	return 0;
}

static int zte_fpga_mmap(struct file *filp, struct vm_area_struct *vma)
{
	struct nnp_fpga_accel_state *accel = READ_ONCE(g_fpga_accel);
	unsigned long size = vma->vm_end - vma->vm_start;

	if (!accel || !accel->arena)
		return -ENODEV;
	if (vma->vm_pgoff != 0UL || size == 0UL || size > ZTE_FPGA_ARENA_SIZE)
		return -EINVAL;
	return remap_vmalloc_range(vma, accel->arena, 0);
}

static long zte_fpga_ioctl_get_info(struct nnp_fpga_accel_state *accel,
				    void __user *argp)
{
	struct zte_fpga_info info;

	memset(&info, 0, sizeof(info));
	mutex_lock(&accel->hw_lock);
	(void)nnp_fpga_ensure_probed_locked(accel);
	info.arena_size = ZTE_FPGA_ARENA_SIZE;
	info.slot_size = ZTE_FPGA_ARENA_SLOT_SIZE;
	info.num_slots = ZTE_FPGA_ARENA_NUM_SLOTS;
	info.ring_window = accel->ring_window ? accel->ring_window : 4U;
	info.max_record_bytes = accel->max_record_bytes ? accel->max_record_bytes : 1840U;
	info.magic_ver = accel->magic_ver;
	info.crypto_cap = accel->crypto_cap;
	info.link_up = accel->vpriv->base.comp_link_up ? 1U : 0U;
	mutex_unlock(&accel->hw_lock);

	info.tx_frames = (u64)atomic64_read(&accel->tx_frames);
	info.rx_frames = (u64)atomic64_read(&accel->rx_frames);
	info.batch_calls = (u64)atomic64_read(&accel->batch_calls);
	info.total_jobs = (u64)atomic64_read(&accel->total_jobs);
	info.total_bytes = (u64)atomic64_read(&accel->total_bytes);
	info.timeouts = (u64)atomic64_read(&accel->timeouts);

	if (copy_to_user(argp, &info, sizeof(info)))
		return -EFAULT;
	return 0;
}

static long zte_fpga_ioctl_ctrl_op(struct nnp_fpga_accel_state *accel,
				   void __user *argp)
{
	struct zte_fpga_ctrl_req req;
	u32 rval = 0U;
	int err;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;

	mutex_lock(&accel->hw_lock);
	err = nnp_fpga_ctrl_op_locked(
		accel, req.write ? FPGA_CTRL_OP_WRITE : FPGA_CTRL_OP_READ,
		req.addr, req.val, &rval);
	mutex_unlock(&accel->hw_lock);
	if (err)
		return err;

	req.val = rval;
	if (!req.write && copy_to_user(argp, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long zte_fpga_ioctl_key_op(struct nnp_fpga_accel_state *accel,
				  void __user *argp)
{
	struct zte_fpga_key_req req;
	u32 meta;
	int i, err = 0;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (req.slot >= 512U || req.alg > 2U)
		return -EINVAL;

	mutex_lock(&accel->hw_lock);
	err = nnp_fpga_ensure_probed_locked(accel);
	if (err)
		goto out_unlock;

	if (req.valid) {
		for (i = 0; i < 8; ++i) {
			u32 w = get_unaligned_be32(&req.key[i * 4]);

			err = nnp_fpga_ctrl_op_locked(
				accel, FPGA_CTRL_OP_WRITE,
				(u16)(FPGA_REG_KEY_BASE + i * 4), w, NULL);
			if (err)
				goto out_unlock;
		}
	}
	meta = 0x80000000U | (((u32)req.alg & 0x7U) << 9) |
	       ((u32)req.slot & 0x1ffU) | (req.valid ? BIT(12) : 0U);
	err = nnp_fpga_ctrl_op_locked(accel, FPGA_CTRL_OP_WRITE,
				      FPGA_REG_KEY_META, meta, NULL);

out_unlock:
	mutex_unlock(&accel->hw_lock);
	memzero_explicit(&req, sizeof(req));
	return err;
}

static long zte_fpga_ioctl_submit_batch(struct nnp_fpga_accel_state *accel,
					void __user *argp)
{
	struct zte_fpga_batch_req breq;
	void __user *ujobs;
	size_t bytes;
	u32 i;
	int err;

	if (copy_from_user(&breq, argp, sizeof(breq)))
		return -EFAULT;
	if (breq.num_jobs == 0U || breq.num_jobs > ZTE_FPGA_MAX_BATCH_JOBS)
		return -EINVAL;

	ujobs = u64_to_user_ptr(breq.jobs_ptr);
	bytes = (size_t)breq.num_jobs * sizeof(struct zte_fpga_job_desc);

	mutex_lock(&accel->hw_lock);
	err = nnp_fpga_ensure_probed_locked(accel);
	if (unlikely(err)) {
		mutex_unlock(&accel->hw_lock);
		return err;
	}

	if (copy_from_user(accel->jobs, ujobs, bytes)) {
		mutex_unlock(&accel->hw_lock);
		return -EFAULT;
	}

	for (i = 0U; i < breq.num_jobs; ++i) {
		const struct zte_fpga_job_desc *j = &accel->jobs[i];

		if (j->key_id >= 512U || j->alg > 2U ||
		    j->aad_len > 1800U ||
		    j->data_len > accel->max_record_bytes ||
		    (u64)j->aad_off + j->aad_len > ZTE_FPGA_ARENA_SIZE ||
		    (u64)j->in_off + j->data_len > ZTE_FPGA_ARENA_SIZE ||
		    (u64)j->out_off + j->data_len > ZTE_FPGA_ARENA_SIZE) {
			mutex_unlock(&accel->hw_lock);
			return -EINVAL;
		}
	}

	err = nnp_fpga_submit_batch_locked(accel, breq.num_jobs);
	if (!err && copy_to_user(ujobs, accel->jobs, bytes))
		err = -EFAULT;
	mutex_unlock(&accel->hw_lock);
	return err;
}

static long zte_fpga_unlocked_ioctl(struct file *filp, unsigned int cmd,
				    unsigned long arg)
{
	struct nnp_fpga_accel_state *accel = READ_ONCE(g_fpga_accel);
	void __user *argp = (void __user *)arg;

	if (unlikely(!accel))
		return -ENODEV;

	switch (cmd) {
	case ZTE_FPGA_IOC_GET_INFO:
		return zte_fpga_ioctl_get_info(accel, argp);
	case ZTE_FPGA_IOC_CTRL_OP:
		return zte_fpga_ioctl_ctrl_op(accel, argp);
	case ZTE_FPGA_IOC_KEY_OP:
		return zte_fpga_ioctl_key_op(accel, argp);
	case ZTE_FPGA_IOC_SUBMIT_BATCH:
		return zte_fpga_ioctl_submit_batch(accel, argp);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations zte_fpga_fops = {
	.owner          = THIS_MODULE,
	.unlocked_ioctl = zte_fpga_unlocked_ioctl,
	.compat_ioctl   = compat_ptr_ioctl,
	.mmap           = zte_fpga_mmap,
};

int nnp_fpga_accel_init(struct nnp_kmod_priv *vpriv)
{
	struct nnp_priv *priv = &vpriv->base;
	struct nnp_fpga_accel_state *accel;
	unsigned int i;
	int err;

	if (!priv->comp_own_xmac || READ_ONCE(g_fpga_accel))
		return 0;

	accel = kzalloc(sizeof(*accel), GFP_KERNEL);
	if (!accel)
		return -ENOMEM;

	accel->vpriv = vpriv;
	mutex_init(&accel->hw_lock);
	spin_lock_init(&accel->rx_lock);
	init_completion(&accel->win_done);
	init_completion(&accel->ctrl_done);
	accel->ring_window = 4U;
	accel->max_record_bytes = 1840U;

	accel->arena = vmalloc_user(ZTE_FPGA_ARENA_SIZE);
	if (!accel->arena) {
		err = -ENOMEM;
		goto err_free;
	}
	accel->cont_buf = vmalloc(ZTE_FPGA_ARENA_SLOT_SIZE);
	if (!accel->cont_buf) {
		vfree(accel->cont_buf);
	vfree(accel->arena);
		err = -ENOMEM;
		goto err_free;
	}

	for (i = 0U; i < FPGA_TX_POOL_COUNT; ++i) {
		accel->tx_buf[i] = kmalloc(FPGA_TX_BUF_BYTES, GFP_KERNEL);
		if (!accel->tx_buf[i]) {
			err = -ENOMEM;
			goto err_dma;
		}
		accel->tx_dma[i] = dma_map_single(priv->dev, accel->tx_buf[i],
						  FPGA_TX_BUF_BYTES,
						  DMA_TO_DEVICE);
		if (dma_mapping_error(priv->dev, accel->tx_dma[i])) {
			accel->tx_dma[i] = 0;
			kfree(accel->tx_buf[i]);
			accel->tx_buf[i] = NULL;
			err = -ENOMEM;
			goto err_dma;
		}
	}

	accel->miscdev.minor = MISC_DYNAMIC_MINOR;
	accel->miscdev.name  = ZTE_FPGA_DEV_NAME;
	accel->miscdev.fops  = &zte_fpga_fops;
	accel->miscdev.mode  = 0660;

	WRITE_ONCE(g_fpga_accel, accel);
	err = misc_register(&accel->miscdev);
	if (err) {
		WRITE_ONCE(g_fpga_accel, NULL);
		goto err_dma;
	}
	accel->misc_registered = true;
	dev_info(priv->dev,
		 "nnp: /dev/%s zero-copy Arena (%u KiB) + direct XMAC0 fastpath ready\n",
		 ZTE_FPGA_DEV_NAME, ZTE_FPGA_ARENA_SIZE / 1024U);
	return 0;

err_dma:
	for (i = 0U; i < FPGA_TX_POOL_COUNT; ++i) {
		if (accel->tx_buf[i]) {
			if (accel->tx_dma[i])
				dma_unmap_single(priv->dev, accel->tx_dma[i],
						 FPGA_TX_BUF_BYTES,
						 DMA_TO_DEVICE);
			kfree(accel->tx_buf[i]);
		}
	}
	vfree(accel->cont_buf);
	vfree(accel->arena);
err_free:
	kfree(accel);
	return err;
}

void nnp_fpga_accel_exit(struct nnp_kmod_priv *vpriv)
{
	struct nnp_fpga_accel_state *accel = READ_ONCE(g_fpga_accel);
	struct nnp_priv *priv = &vpriv->base;
	unsigned int i;

	if (!accel || accel->vpriv != vpriv)
		return;

	WRITE_ONCE(g_fpga_accel, NULL);
	if (accel->misc_registered)
		misc_deregister(&accel->miscdev);

	mutex_lock(&accel->hw_lock);
	mutex_unlock(&accel->hw_lock);

	for (i = 0U; i < FPGA_TX_POOL_COUNT; ++i) {
		if (accel->tx_buf[i]) {
			if (accel->tx_dma[i])
				dma_unmap_single(priv->dev, accel->tx_dma[i],
						 FPGA_TX_BUF_BYTES,
						 DMA_TO_DEVICE);
			kfree(accel->tx_buf[i]);
		}
	}
	vfree(accel->cont_buf);
	vfree(accel->arena);
	kfree(accel);
}
