/*
 * Per-process reclaim, driven by writes to /proc/<pid>/reclaim.
 *
 * Android's CachedAppOptimizer writes "file", "anon" or "all" there to push a
 * cached app's memory out: directly on Android 11, and on Android 12 when
 * process_madvise(2) is missing. Based on the per-process reclaim patch that
 * 3.10/3.18 vendor kernels carried, with the rule of upstream MADV_PAGEOUT
 * (5.4): only pages that this process alone maps are reclaimed, so library,
 * zygote and other shared pages stay resident for the processes using them.
 *
 * "file" drops page cache pages (dirty ones are left to writeback), "anon"
 * swaps out swap-backed pages (anonymous and shmem) and does nothing without
 * swap, "all" does both.
 */
#include <linux/mm.h>
#include <linux/huge_mm.h>
#include <linux/hugetlb.h>
#include <linux/sched.h>
#include <linux/swap.h>
#include <linux/mm_inline.h>
#include <linux/vmstat.h>

#include "internal.h"

struct reclaim_walk_ctl {
	struct vm_area_struct *vma;
	int type;			/* PROCESS_RECLAIM_* */
	unsigned long nr_reclaimed;
};

static int reclaim_pte_range(pmd_t *pmd, unsigned long addr,
			     unsigned long end, struct mm_walk *walk)
{
	struct reclaim_walk_ctl *ctl = walk->private;
	struct vm_area_struct *vma = ctl->vma;
	pte_t *orig_pte, *pte, ptent;
	spinlock_t *ptl;
	struct page *page;
	LIST_HEAD(page_list);
	int isolated;

	split_huge_page_pmd(vma, addr, pmd);
	if (pmd_trans_unstable(pmd))
		return 0;
next_batch:
	if (fatal_signal_pending(current))
		return -EINTR;

	isolated = 0;
	orig_pte = pte = pte_offset_map_lock(vma->vm_mm, pmd, addr, &ptl);
	for (; addr != end; pte++, addr += PAGE_SIZE) {
		if (isolated >= SWAP_CLUSTER_MAX)
			break;
		ptent = *pte;
		if (!pte_present(ptent))
			continue;
		page = vm_normal_page(vma, addr, ptent);
		if (!page)
			continue;
		if (!(ctl->type & (page_is_file_cache(page) ?
				   PROCESS_RECLAIM_FILE : PROCESS_RECLAIM_ANON)))
			continue;
		/* Leave pages that other processes map too. */
		if (page_mapcount(page) != 1)
			continue;
		/* The mapping, held under the pte lock, pins the page. */
		if (isolate_lru_page(page))
			continue;
		if (PageUnevictable(page)) {
			putback_lru_page(page);
			continue;
		}
		list_add(&page->lru, &page_list);
		inc_zone_page_state(page, NR_ISOLATED_ANON +
				    page_is_file_cache(page));
		isolated++;
	}
	pte_unmap_unlock(orig_pte, ptl);

	if (isolated)
		ctl->nr_reclaimed += reclaim_pages_from_list(&page_list);
	cond_resched();
	if (addr != end)
		goto next_batch;
	return 0;
}

/*
 * Reclaim the pages of @mm selected by @type (PROCESS_RECLAIM_*). Stops early
 * when the caller gets a fatal signal. Returns the number of pages reclaimed.
 */
unsigned long process_reclaim(struct mm_struct *mm, int type)
{
	struct reclaim_walk_ctl ctl = { .type = type };
	struct mm_walk walk = {
		.pmd_entry = reclaim_pte_range,
		.mm = mm,
		.private = &ctl,
	};
	struct vm_area_struct *vma;

	if (get_nr_swap_pages() <= 0)
		ctl.type &= ~PROCESS_RECLAIM_ANON;
	if (!ctl.type)
		return 0;

	/* Let this CPU's pending LRU additions be isolated too. */
	lru_add_drain();

	down_read(&mm->mmap_sem);
	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		if (is_vm_hugetlb_page(vma))
			continue;
		if (vma->vm_flags & (VM_LOCKED | VM_PFNMAP | VM_IO))
			continue;
		ctl.vma = vma;
		if (walk_page_range(vma->vm_start, vma->vm_end, &walk))
			break;
	}
	up_read(&mm->mmap_sem);

	return ctl.nr_reclaimed;
}
