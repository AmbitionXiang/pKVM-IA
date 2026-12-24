// SPDX-License-Identifier: GPL-2.0

#include <linux/sizes.h>
#include <asm/pkvm_spinlock.h>
#include "iommu_map.h"
#include "memory.h"
#include "mmu.h"
#include "pkvm.h"

#ifdef CONFIG_PKVM_INTEL

#define BACKING_BLOCK_SIZE	SZ_16M

static_assert(BACKING_BLOCK_SIZE / PAGE_SIZE <= U16_MAX);

/* Protects backing_vm_id, its block counts and whole-range validation. */
static DEFINE_PKVM_SPINLOCK(hpa_backing_lock);

/* One contiguous row per VM handle, retained until teardown completes. */
static u16 *backing_counts;
static unsigned long blocks_per_vm;
static unsigned long skipped_blocks[PKVM_MEMBLOCK_REGIONS];

/*
 * Omit whole blocks of non-RAM. Two regions sharing a partial block must
 * use the same counter, even if a hole separates them.
 */
static unsigned long nr_backing_blocks(unsigned long *skipped)
{
	unsigned long end = 0, holes = 0;
	unsigned int i;

	for (i = 0; i < pkvm_memblock_nr; i++) {
		const struct memblock_region *reg = &pkvm_memory[i];
		unsigned long first = reg->base / BACKING_BLOCK_SIZE;

		if (first > end)
			holes += first - end;
		if (skipped)
			skipped[i] = holes;
		end = DIV_ROUND_UP(reg->base + reg->size, BACKING_BLOCK_SIZE);
	}

	return end - holes;
}

static unsigned long backing_table_pages(unsigned long blocks)
{
	return PFN_UP(blocks * MAX_PKVM_VMS * sizeof(*backing_counts));
}

unsigned long pkvm_hpa_backing_pages(void)
{
	return backing_table_pages(nr_backing_blocks(NULL));
}

int pkvm_init_hpa_backing(void)
{
	blocks_per_vm = nr_backing_blocks(skipped_blocks);
	backing_counts = pkvm_early_alloc_contig(backing_table_pages(blocks_per_vm));

	return backing_counts ? 0 : -ENOMEM;
}

static u16 *backing_count(u8 id, unsigned long index)
{
	return &backing_counts[(id - 1) * blocks_per_vm + index];
}

static u64 backing_block_end(u64 start, u64 end)
{
	return min(end, round_up(start + 1, BACKING_BLOCK_SIZE));
}

static bool valid_hpa_range(u64 start, u64 end)
{
	return start < end && IS_ALIGNED(start, PAGE_SIZE) &&
		IS_ALIGNED(end, PAGE_SIZE);
}

/*
 * Return the first block of a RAM range. Unlike is_memory_range(), allow
 * adjacent RAM regions, which all have the same number of skipped blocks.
 */
static long backing_block_index(u64 start, u64 end)
{
	unsigned long block = start / BACKING_BLOCK_SIZE;
	unsigned int i;

	for (i = 0; i < pkvm_memblock_nr; i++) {
		u64 base = pkvm_memory[i].base;
		u64 limit = base + pkvm_memory[i].size;

		if (start >= limit)
			continue;
		if (start < base)
			break;
		if (end <= limit)
			return block - skipped_blocks[i];
		start = limit;
	}

	return -EINVAL;
}

/* Caller holds host_mmu_lock and hpa_backing_lock. */
static bool reusable_backing(struct pkvm_page *page)
{
	struct pkvm_vm *old_vm;

	old_vm = pkvm_get_vm(page->backing_vm_id - 1);
	if (old_vm) {
		pkvm_put_vm(old_vm);
		return false;
	}

	/* A detached VM is not proof that its pages or DMA have been reclaimed. */
	return page->owner == PKVM_ID_HOST &&
		page->host_state == PKVM_PAGE_OWNED && !page->refcount &&
		!page->host_share_hyp_count && !page->host_share_guest_count;
}

/* Caller has validated the entire range under hpa_backing_lock. */
static void set_backing_range(u64 start, u64 end, u8 id, unsigned long index)
{
	while (start < end) {
		u64 limit = backing_block_end(start, end);
		unsigned int added = 0;

		for_each_pkvm_page(page, start, limit - start) {
			u8 old = page->backing_vm_id;

			if (old == id)
				continue;
			if (old)
				(*backing_count(old, index))--;
			page->backing_vm_id = id;
			added++;
		}

		*backing_count(id, index) += added;
		start = limit;
		index++;
	}
}

int pkvm_register_hpa_vm(u64 hpa_start, u64 hpa_end, int vm_handle)
{
	struct pkvm_vm *vm;
	long index;
	int ret = 0;
	u8 id;

	if (!valid_hpa_range(hpa_start, hpa_end))
		return -EINVAL;

	index = backing_block_index(hpa_start, hpa_end);
	if (index < 0)
		return index;

	vm = pkvm_get_vm(vm_handle);
	if (!vm)
		return -ENOENT;
	id = vm_handle + 1;

	/* Serialize stale-ID reuse with ownership transitions and DMA pinning. */
	pkvm_host_mmu_lock();
	pkvm_spin_lock(&hpa_backing_lock);
	/* Validate first: a conflict must not leave a partially updated range. */
	for_each_pkvm_page(page, hpa_start, hpa_end - hpa_start) {
		if (page->backing_vm_id && page->backing_vm_id != id &&
		    !reusable_backing(page)) {
			ret = -EPERM;
			goto unlock;
		}
	}
	set_backing_range(hpa_start, hpa_end, id, index);
unlock:
	pkvm_spin_unlock(&hpa_backing_lock);
	pkvm_host_mmu_unlock();
	pkvm_put_vm(vm);
	return ret;
}

int pkvm_lookup_hpa_vm(u64 hpa_start, u64 hpa_end)
{
	struct pkvm_vm *vm;
	u8 id;
	int ret;

	if (!valid_hpa_range(hpa_start, hpa_end))
		return -EINVAL;
	/* MMIO has no pkvm_page; retain the existing unregistered classification. */
	if (backing_block_index(hpa_start, hpa_end) < 0)
		return is_mmio_range(hpa_start, hpa_end - hpa_start) ?
			-ENOENT : -EINVAL;

	pkvm_spin_lock(&hpa_backing_lock);
	id = pkvm_phys_to_page(hpa_start)->backing_vm_id;
	ret = id ? id - 1 : -ENOENT;
	for_each_pkvm_page(page, hpa_start, hpa_end - hpa_start) {
		if (page->backing_vm_id != id) {
			ret = -EXDEV;
			break;
		}
	}
	/* Take the reference before the ID can change or the handle be recycled. */
	if (ret >= 0) {
		vm = pkvm_get_vm(ret);
		if (!vm)
			ret = -ESHUTDOWN;
	}
	pkvm_spin_unlock(&hpa_backing_lock);
	/* The caller owns the reference represented by a nonnegative handle. */
	return ret;
}

/* Caller holds hpa_backing_lock. Other RAM slices may share this count. */
static void clear_backing_block(u64 start, u64 end, u8 id, unsigned long index)
{
	u16 *count = backing_count(id, index);
	unsigned int cleared = 0;

	if (!*count)
		return;

	for_each_pkvm_page(page, start, end - start) {
		if (page->backing_vm_id == id) {
			page->backing_vm_id = 0;
			cleared++;
		}
	}

	*count -= cleared;
}

/* Caller holds host_mmu_lock, before making reclaimed pages host-accessible. */
void pkvm_clear_hpa_backing(u64 start, u64 size, int vm_handle)
{
	u64 end = start + size;
	u8 id = vm_handle + 1;
	long index;

	index = backing_block_index(start, end);
	if (index < 0)
		return;

	pkvm_spin_lock(&hpa_backing_lock);
	while (start < end) {
		u64 limit = backing_block_end(start, end);

		clear_backing_block(start, limit, id, index);
		start = limit;
		index++;
	}
	pkvm_spin_unlock(&hpa_backing_lock);
}

void pkvm_destroy_hpa_backing(struct pkvm_vm *vm)
{
	u8 id = vm->kvm.arch.pkvm.handle + 1;
	unsigned int i;

	/* The handle stays reserved throughout this scan, including between batches. */
	for (i = 0; i < pkvm_memblock_nr; i++) {
		u64 start = pkvm_memory[i].base;
		u64 end = start + pkvm_memory[i].size;
		unsigned long index = start / BACKING_BLOCK_SIZE - skipped_blocks[i];

		while (start < end) {
			u64 limit = backing_block_end(start, end);

			pkvm_spin_lock(&hpa_backing_lock);
			clear_backing_block(start, limit, id, index);
			pkvm_spin_unlock(&hpa_backing_lock);
			start = limit;
			index++;
		}
	}
}

#endif /* CONFIG_PKVM_INTEL */
