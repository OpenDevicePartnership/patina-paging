//! AArch64-specific implementation of page table management, including address translation and memory attribute
//! handling.
//!
//! ## License
//!
//! Copyright (c) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
use reg::ExceptionLevel;
use structs::*;

use crate::{
    MappedRegion, MemoryAttributes, PageTable, PagingType, PtError,
    arch::PageTableHal,
    page_allocator::PageAllocator,
    paging::PageTableInternal,
    structs::{VirtualAddress, *},
};

#[cfg_attr(coverage, coverage(off))]
// Reg implements hardware abstractions, which cannot be meaningfully tested in unit tests.
mod reg;
mod structs;
#[cfg(test)]
#[cfg_attr(coverage, coverage(off))]
mod tests;

const MAX_VA_BITS: u64 = 48;

/// Bits that are reserved and should be set to 1 in TCR_EL2 when E2H is clear.
const TCR_EL2_RES1_BITS: u64 = (1 << 31) | (1 << 23);

const TCR_EL2_PS_SHIFT: u64 = 16;

const TCR_DUAL_IPS_SHIFT: u64 = 32;

const TCR_DUAL_TG1_4KB: u64 = 0b10 << 30;

const TCR_DUAL_EPD1: u64 = 1 << 23;

const TCR_SH0_INNER_SHAREABLE: u64 = 0b11 << 12;

// TCR Outer cacheability attributes
const TCR_ORGN0_WB_WA: u64 = 1 << 10;

// TCR Inner cacheability attributes
const TCR_IRGN0_WB_WA: u64 = 1 << 8;

// TCR Physical Address Size bits (PS/IPS)
const TCR_PS_4GB: u64 = 0;
const TCR_PS_64GB: u64 = 1;
const TCR_PS_1TB: u64 = 2;
const TCR_PS_4TB: u64 = 3;
const TCR_PS_16TB: u64 = 4;
const TCR_PS_256TB: u64 = 5;

// MAIR encoding:
// Index 0: 0x00 = Device-nGnRnE           (Uncached)
// Index 1: 0x44 = Normal Non-Cacheable    (WriteCombining)
// Index 2: 0xBB = Normal Write-Through    (WriteThrough)
// Index 3: 0xFF = Normal Write-Back       (WriteBack)
const MAIR: u64 = (0x44 << 8) | (0xBB << 16) | (0xFF << 24);

/// TCR_EL2.T0SZ defines the size of the VA space addressed by TTBR0_EL2. The VA space size is 2^(64 - t0sz) bytes.
/// We always want to set the minimum size of TCR_EL2.T0SZ to 16, which gives us a 48-bit VA space. This allows
/// us to use the self map beyond PA space (depending on platform)
const TCR_T0SZ_48_BIT_VA: u64 = 16;

/// Default TCR_EL2 with E2H clear and a 48-bit VA space.
const TCR_EL2_DEFAULTS: u64 =
    TCR_ORGN0_WB_WA | TCR_IRGN0_WB_WA | TCR_SH0_INNER_SHAREABLE | TCR_EL2_RES1_BITS | TCR_T0SZ_48_BIT_VA;

/// Default TCR for EL1 or EL2 with E2H set. Use only TTBR0 with a 48-bit VA space.
///
/// Due to Cortex-A57 erratum 822227 we must set TG1[1] == 1, regardless of EPD1.
const TCR_DUAL_DEFAULTS: u64 =
    TCR_ORGN0_WB_WA | TCR_IRGN0_WB_WA | TCR_SH0_INNER_SHAREABLE | TCR_T0SZ_48_BIT_VA | TCR_DUAL_TG1_4KB | TCR_DUAL_EPD1;

fn translation_control(tcr_ps: u64, dual_regime: bool) -> u64 {
    if dual_regime {
        TCR_DUAL_DEFAULTS | (tcr_ps << TCR_DUAL_IPS_SHIFT)
    } else {
        TCR_EL2_DEFAULTS | (tcr_ps << TCR_EL2_PS_SHIFT)
    }
}

pub struct AArch64PageTable<P: PageAllocator> {
    arch: PageTableArchAArch64,
    internal: PageTableInternal<P, PageTableArchAArch64>,
}

impl<P: PageAllocator> AArch64PageTable<P> {
    pub fn new(page_allocator: P, paging_type: PagingType) -> Result<Self, PtError> {
        if paging_type == PagingType::Paging5Level {
            return Err(PtError::UnsupportedPagingType);
        }
        let arch = PageTableArchAArch64;
        let internal = PageTableInternal::new(page_allocator, &arch, paging_type)?;
        Ok(Self { arch, internal })
    }

    /// Create a page table from existing page table base. This can be used to
    /// parse or edit an existing identity mapped page table.
    ///
    /// # Safety
    ///
    /// This routine will return a struct that will parse memory addresses from
    /// PFNs in the provided base, so that caller is responsible for ensuring
    /// safety of that base.
    ///
    pub unsafe fn from_existing(base: u64, page_allocator: P, paging_type: PagingType) -> Result<Self, PtError> {
        let arch = PageTableArchAArch64;
        let internal = unsafe { PageTableInternal::from_existing(page_allocator, &arch, base, paging_type)? };
        Ok(Self { arch, internal })
    }

    /// Consumes the page table structure and returns the page table root.
    pub fn into_page_table_root(self) -> u64 {
        self.internal.into_page_table_root()
    }

    /// Returns an iterator over the present entries in the page table.
    ///
    /// The iterator performs a depth-first walk of the page table hierarchy,
    /// yielding one [`MappedRegion`] for each present leaf entry. Region
    /// attributes include any restrictions inherited from parent table entries.
    ///
    /// When `leaf_only` is false the iterator also yields each table entry,
    /// before the entries of the child table it points to. Use
    /// [`MappedRegion::is_leaf`] to tell the two kinds apart.
    ///
    /// `start_address` controls where the walk begins. `None` walks the entire
    /// table from virtual address 0. `Some(addr)` skips ahead so the first
    /// reported region is the mapping that contains `addr` (or the next mapping
    /// after it), avoiding a walk of earlier portions of the table.
    ///
    /// The crate's reserved self-map and zero-VA root entries are skipped so the
    /// iterator only reports genuine mappings.
    pub fn iter_entries(&self, start_address: Option<u64>, leaf_only: bool) -> impl Iterator<Item = MappedRegion> + '_ {
        self.internal.iter_entries(&self.arch, start_address, leaf_only)
    }

    /// Opens a page table manager for the currently active page tables.
    ///
    /// This reads the current TTBR0 register to determine the active page table
    /// root and reads TCR.T0SZ to detect whether 4-level or 5-level paging is
    /// active.
    ///
    /// # Safety
    ///
    /// This is unsafe because it creates a second manager for the currently
    /// active page tables. The caller must ensure that no other code modifies
    /// the page tables while this manager is in use.
    ///
    /// Additionally, the caller is responsible for ensuring that paging is enabled
    /// and the page table is a completely valid structure.
    ///
    #[cfg_attr(coverage, coverage(off))] // This requires hardware for meaningful testing.
    pub unsafe fn open_active(page_allocator: P) -> Result<Self, PtError> {
        let base = reg::get_ttbr0();
        let paging_type = detect_paging_type()?;
        // SAFETY: The caller guarantees that the base from TTBR0 is valid and
        // no concurrent modification will occur.
        unsafe { Self::from_existing(base, page_allocator, paging_type) }
    }
}

/// Detect whether 4-level or 5-level paging is active by reading TCR.T0SZ.
#[cfg_attr(coverage, coverage(off))] // This requires hardware for meaningful testing.
fn detect_paging_type() -> Result<PagingType, PtError> {
    let tcr = reg::get_tcr();
    let tg0 = (tcr >> 14) & 0b11; // TG0 is bits [15:14]
    if tg0 != 0 {
        // Only 4kb granularity is supported
        return Err(PtError::UnsupportedPagingType);
    }

    let t0sz = tcr & 0x3F; // T0SZ is bits [5:0]
    let va_bits = 64 - t0sz;

    match va_bits {
        40..=48 => Ok(PagingType::Paging4Level),
        49..=52 => Ok(PagingType::Paging5Level),
        _ => Err(PtError::UnsupportedPagingType),
    }
}

impl<P: PageAllocator> PageTable for AArch64PageTable<P> {
    fn map_memory_region(
        &mut self,
        address: u64,
        size: u64,
        attributes: crate::MemoryAttributes,
    ) -> Result<(), PtError> {
        self.internal.map_memory_region(&self.arch, address, size, attributes)
    }

    fn map_aliased_memory_region(
        &mut self,
        va: u64,
        pa: u64,
        size: u64,
        attributes: MemoryAttributes,
    ) -> Result<(), PtError> {
        self.internal.map_aliased_memory_region(&self.arch, va, pa, size, attributes)
    }

    fn unmap_memory_region(&mut self, address: u64, size: u64) -> Result<(), PtError> {
        self.internal.unmap_memory_region(&self.arch, address, size)
    }

    fn install_page_table(&mut self) -> Result<(), PtError> {
        self.internal.install_page_table(&self.arch)
    }

    fn query_memory_region(&self, address: u64, size: u64) -> Result<crate::MemoryAttributes, PtError> {
        self.internal.query_memory_region(&self.arch, address, size)
    }

    fn dump_page_tables(&self, address: u64, size: u64) -> Result<(), PtError> {
        self.internal.dump_page_tables(&self.arch, address, size)
    }
}

pub(crate) struct PageTableArchAArch64;

impl PageTableHal for PageTableArchAArch64 {
    type PTE = PageTableEntryAArch64;
    const DEFAULT_ATTRIBUTES: MemoryAttributes = MemoryAttributes::Writeback;
    const MAX_ENTRIES: usize = (PAGE_SIZE / 8) as usize;

    /// SAFETY: This function is unsafe because it directly manipulates the page table memory at the given base address
    /// to zero it. The caller must ensure that the base address is valid and points to a page table that can be
    /// safely zeroed.
    unsafe fn zero_page(&self, base: VirtualAddress) {
        unsafe { reg::zero_page(base.into()) };
    }

    fn paging_type_supported(&self, paging_type: crate::PagingType) -> Result<(), PtError> {
        match paging_type {
            crate::PagingType::Paging4Level | crate::PagingType::Paging5Level => Ok(()),
        }
    }

    fn get_zero_va(&self, paging_type: crate::PagingType) -> Result<VirtualAddress, PtError> {
        match paging_type {
            crate::PagingType::Paging4Level => Ok(ZERO_VA_4_LEVEL.into()),
            crate::PagingType::Paging5Level => Err(PtError::UnsupportedPagingType),
        }
    }

    fn invalidate_tlb(&self, va: VirtualAddress) {
        reg::update_translation_table_entry(0, va.into());
    }

    fn get_max_va(&self, page_type: crate::PagingType) -> Result<VirtualAddress, PtError> {
        match page_type {
            crate::PagingType::Paging4Level => Ok(MAX_VA_4_LEVEL.into()),
            crate::PagingType::Paging5Level => Ok(MAX_VA_5_LEVEL.into()),
        }
    }

    fn is_table_active(&self, base: u64) -> bool {
        reg::is_this_page_table_active(base.into())
    }

    /// SAFETY: This function is unsafe because it updates the HW page table registers to install a new page table.
    /// The caller must ensure that the base address is valid and points to a properly constructed page table.
    #[cfg_attr(coverage, coverage(off))] // This manipulates hardware registers that can't be meaningfully tested.
    unsafe fn install_page_table(&self, base: u64, paging_type: PagingType) -> Result<(), PtError> {
        if paging_type != PagingType::Paging4Level {
            log::error!("Only 4-level page tables are supported on AArch64");
            return Err(PtError::UnsupportedPagingType);
        }

        if !reg::is_mmu_enabled() {
            // Building the page tables with the MMU is currently not tested.
            // There is no technical limitation for supporting this but creating
            // complex memory structures like the page tables is risky when the
            // MMU is disabled as previously populated cache lines may be written
            // back to memory, overwriting parts of the structure. This can be
            // solved with careful cache management, but until this is implemented
            // and tested, log a warning.
            log::warn!("Building page tables with MMU disabled is untested!");
        }

        // Log a warning for EL1 support until it is properly tested.
        let exception_level = reg::get_current_el();
        if exception_level == ExceptionLevel::EL1 {
            log::warn!("EL1 paging support is untested!");
        }

        let pa_bits = reg::get_phys_addr_bits();
        let max_address_bits = core::cmp::min(pa_bits, MAX_VA_BITS);
        let max_address = (1 << max_address_bits) - 1;
        let tcr_ps = if max_address < SIZE_4GB {
            TCR_PS_4GB
        } else if max_address < SIZE_64GB {
            TCR_PS_64GB
        } else if max_address < SIZE_1TB {
            TCR_PS_1TB
        } else if max_address < SIZE_4TB {
            TCR_PS_4TB
        } else if max_address < SIZE_16TB {
            TCR_PS_16TB
        } else if max_address < SIZE_256TB {
            TCR_PS_256TB
        } else {
            log::error!("Unsupported max physical address size: {max_address:#x}");
            return Err(PtError::InvalidParameter);
        };

        let dual_regime = exception_level.uses_dual_translation_regime();
        let tcr = translation_control(tcr_ps, dual_regime);

        log::info!(
            "Installing page table at {exception_level:?} (dual regime: {dual_regime}). TTBR0: {base:#x} TCR: {tcr:#x} MAIR: {MAIR:#x}"
        );

        // SAFETY: The caller guarantees that base points to a valid, properly
        // constructed page table and that identity-mapping is in place.
        unsafe { reg::swap_page_tables(base, tcr, MAIR) };

        Ok(())
    }

    fn level_supports_pa_entry(&self, level: PageLevel) -> bool {
        matches!(level, PageLevel::Level3 | PageLevel::Level2 | PageLevel::Level1)
    }

    /// This function returns the base address of the self-mapped page table at the given level for this VA
    /// It is used in the get_entry function to determine the base address in the self map in which to apply
    /// the index within the page table to get the entry we are intending to operate on.
    /// Each index within the VA is multiplied by the memory size that each entry in the page table at that
    /// level covers in order to calculate the correct address. E.g., for a 4-level page table, each PML4 entry
    /// covers 512GB of memory, each PDP entry covers 1GB of memory, each PD entry covers 2MB of memory, and
    /// each PT entry covers 4KB of memory, but when we recurse in the self map to a given level, we shift what
    /// each entry covers to be the size of the next level down for each recursion into the self map we did.
    fn get_self_mapped_base(&self, level: PageLevel, va: VirtualAddress, paging_type: PagingType) -> u64 {
        match paging_type {
            PagingType::Paging4Level => match level {
                PageLevel::Level5 => unimplemented!(),
                PageLevel::Level4 => FOUR_LEVEL_LEVEL4_SELF_MAP_BASE,
                PageLevel::Level3 => FOUR_LEVEL_LEVEL3_SELF_MAP_BASE + (SIZE_4KB * va.get_index(PageLevel::Level4)),
                PageLevel::Level2 => {
                    FOUR_LEVEL_LEVEL2_SELF_MAP_BASE
                        + (SIZE_2MB * va.get_index(PageLevel::Level4))
                        + (SIZE_4KB * va.get_index(PageLevel::Level3))
                }
                PageLevel::Level1 => {
                    FOUR_LEVEL_LEVEL1_SELF_MAP_BASE
                        + (SIZE_1GB * va.get_index(PageLevel::Level4))
                        + (SIZE_2MB * va.get_index(PageLevel::Level3))
                        + (SIZE_4KB * va.get_index(PageLevel::Level2))
                }
            },
            PagingType::Paging5Level => unimplemented!("5-level self-map not supported on AArch64"),
        }
    }

    fn invalidate_tlb_all(&self) {
        reg::invalidate_tlb();
    }
}
#[cfg(test)]
mod hal_tests {
    use super::*;
    use crate::{page_allocator::PageAllocatorStub, structs::PageLevel};

    #[test]
    fn test_translation_control_uses_regime_specific_physical_address_size() {
        // 48-bit physical addresses: PS is bits [18:16], IPS is bits [34:32].
        assert_eq!(translation_control(TCR_PS_256TB, false), 0x8085_3510);
        assert_eq!(translation_control(TCR_PS_256TB, true), 0x0005_8080_3510);
    }

    #[test]
    fn test_paging_type_supported() {
        let arch = PageTableArchAArch64;
        assert!(arch.paging_type_supported(PagingType::Paging4Level).is_ok());
        assert!(arch.paging_type_supported(PagingType::Paging5Level).is_ok());
    }

    #[test]
    fn test_get_zero_va() {
        let arch = PageTableArchAArch64;
        assert_eq!(arch.get_zero_va(PagingType::Paging4Level).unwrap(), ZERO_VA_4_LEVEL.into());
        assert!(arch.get_zero_va(PagingType::Paging5Level).is_err());
    }

    #[test]
    fn test_get_max_va() {
        let arch = PageTableArchAArch64;
        assert_eq!(arch.get_max_va(PagingType::Paging4Level).unwrap(), MAX_VA_4_LEVEL.into());
        assert_eq!(arch.get_max_va(PagingType::Paging5Level).unwrap(), MAX_VA_5_LEVEL.into());
    }

    #[test]
    fn test_level_supports_pa_entry() {
        let arch = PageTableArchAArch64;
        assert!(!arch.level_supports_pa_entry(PageLevel::Level5));
        assert!(!arch.level_supports_pa_entry(PageLevel::Level4));
        assert!(arch.level_supports_pa_entry(PageLevel::Level3));
        assert!(arch.level_supports_pa_entry(PageLevel::Level2));
        assert!(arch.level_supports_pa_entry(PageLevel::Level1));
    }

    #[test]
    fn test_cannot_create_5_level_page_table() {
        let res = AArch64PageTable::new(PageAllocatorStub::new(), PagingType::Paging5Level);
        assert!(res.is_err());
        assert_eq!(res.err().unwrap(), PtError::UnsupportedPagingType);
    }

    #[test]
    fn test_get_self_mapped_base_4_level() {
        let va: VirtualAddress = 0u64.into();
        let arch = PageTableArchAArch64;

        assert_eq!(
            arch.get_self_mapped_base(PageLevel::Level4, va, PagingType::Paging4Level),
            FOUR_LEVEL_LEVEL4_SELF_MAP_BASE
        );
        assert_eq!(
            arch.get_self_mapped_base(PageLevel::Level3, va, PagingType::Paging4Level),
            FOUR_LEVEL_LEVEL3_SELF_MAP_BASE
        );
        assert_eq!(
            arch.get_self_mapped_base(PageLevel::Level2, va, PagingType::Paging4Level),
            FOUR_LEVEL_LEVEL2_SELF_MAP_BASE
        );
        assert_eq!(
            arch.get_self_mapped_base(PageLevel::Level1, va, PagingType::Paging4Level),
            FOUR_LEVEL_LEVEL1_SELF_MAP_BASE
        );
    }
}
