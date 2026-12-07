//! Paging
//!
//! Implementation for identity mapped page table management for x64 and aarch64.
//! This library provides structures that allow building, installing, and editing
//! page tables in a no_std environment and without the use of Alloc.
//!
//! The [`PageTable`] trait provides the interface for managing page tables.
//! The caller must provide an implementation of the [`page_allocator::PageAllocator`]
//! trait which the page table implementation will use to allocate pages of physical
//! memory for use in the page tables.
//!
//! This crate currently contains two concrete implementations of the [`PageTable`]
//! trait: [`x64::X64PageTable`] and [`aarch64::AArch64PageTable`].
//!
//! ## Safety Assumptions
//!
//! This crate is intended for low-level firmware and kernel environments.
//! Using it assumes table-stakes execution conditions:
//! - The caller is running at a privilege level that can safely read/write paging control registers.
//! - Interrupts are disabled while performing page-table mutations that temporarily relax protections.
//!
//! Callers are responsible for upholding these conditions when invoking APIs that touch hardware paging state.
//!
//! ## Features
//!
//! - `supervisor`: Accepts the `MemoryAttributes::Supervisor` attribute and enforces it on X64 by
//!   clearing the User/Supervisor bit of the affected page table entries, restricting those pages to
//!   supervisor-mode access. This feature also disables CPU write protection (clears `CR0.WP`) before
//!   mutating a page table entry and re-enables it immediately afterward, so the entry can be updated
//!   if the page tables are mapped read-only. This feature is only supported on X64. Enabling it for a
//!   non-X64 target (e.g. aarch64) has no effect.
//! - `mockall`: Exposes automocks for consumers writing
//!   tests on targets with the Rust standard library.
//!
//! ## Examples
//!
//! ``` rust
//! use patina_paging::{aarch64, x64, MemoryAttributes, PageTable, PagingType, PtError};
//! use patina_paging::page_allocator::PageAllocator;
//!
//! struct MyPageAllocator;
//! impl PageAllocator for MyPageAllocator {
//!    fn allocate_page(&mut self, align: u64, size: u64, is_root: bool) -> Result<u64, PtError> {
//!       // Return page aligned address of the allocated page, or an error.
//!       Ok(0)
//!    }
//! }
//!
//! fn main_x64() -> Result<(), PtError> {
//!     // Create a X64 page table.
//!     let mut allocator = MyPageAllocator;
//!     let mut page_table = x64::X64PageTable::new(allocator, PagingType::Paging4Level)?;
//!
//!     // Map a memory region with read-only and write-back attributes.
//!     page_table.map_memory_region(0x1000, 0x2000, MemoryAttributes::ReadOnly | MemoryAttributes::Writeback)?;
//!
//!     // Install the page table.
//!     page_table.install_page_table()?;
//!     Ok(())
//! }
//!
//! fn main_aarch64() -> Result<(), PtError> {
//!     // Create a AArch64 page table.
//!     let mut allocator = MyPageAllocator;
//!     let mut page_table = aarch64::AArch64PageTable::new(allocator, PagingType::Paging4Level)?;
//!
//!     // Map a memory region with read-only and write-back attributes.
//!     page_table.map_memory_region(0x1000, 0x2000, MemoryAttributes::ReadOnly | MemoryAttributes::Writeback).unwrap();
//!
//!     // Install the page table.
//!     page_table.install_page_table()?;
//!     Ok(())
//! }
//! ```
//!
//! ## License
//!
//! Copyright (c) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!

#![cfg_attr(not(test), no_std)]
#![cfg_attr(coverage, feature(coverage_attribute))]

#[cfg(feature = "mockall")]
extern crate std;

pub mod aarch64;
pub(crate) mod arch;
pub mod page_allocator;
pub(crate) mod paging;
pub(crate) mod structs;
#[cfg(test)]
#[cfg_attr(coverage, coverage(off))]
mod tests;
pub mod x64;
use bitflags::bitflags;

/// Paging error codes. These are used to indicate errors that occur during
/// paging operations. The errors are returned as a `Result` type, where
/// `Ok(T)` indicates success and `Err(PtError)` indicates an error.
#[derive(Debug, PartialEq)]
pub enum PtError {
    /// Invalid parameter.
    InvalidParameter,

    /// Out of resources. Usually indicating that the page allocator ran out of
    /// memory.
    OutOfResources,

    /// No mapping exists for the entire range.
    NoMapping,

    /// The attributes attempting to be set are incompatible
    IncompatibleMemoryAttributes,

    /// Provided base address is not aligned to the page size.
    UnalignedPageBase,

    /// The provided address is not aligned to the page size.
    UnalignedAddress,

    /// The provided size is not aligned to the page size.
    UnalignedMemoryRange,

    /// A memory range is not valid.
    InvalidMemoryRange,

    /// The range specified contains some pages that are mapped and some that are unmapped.
    InconsistentMappingAcrossRange,

    /// Paging type not supported by this implementation.
    UnsupportedPagingType,

    /// The base address and range would cause an overflow when performing page table operations.
    AdditionOverflow,

    /// The base address and range would cause an underflow when performing page table operations.
    SubtractionUnderflow,

    /// An internal error occurred. This usually indicates a bug in the paging implementation.
    InternalError,

    /// Page table allocation failed.
    AllocationFailure,

    /// The attributes across the range are not the same
    NonUniformMemoryAttributes,
}

#[derive(Debug, PartialEq)]
enum RangeMappingState {
    Uninitialized,
    Mapped(MemoryAttributes),
    Unmapped,
}

// NOTE: On X64, Memory caching attributes are handled via MTRRs. On AArch64,
// paging handles both memory access and caching attributes. Hence we defined
// both of them here.
bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct MemoryAttributes: u64 {
        // Memory Caching Attributes
        const Uncached       = 0x00000000_00000001u64;
        const WriteCombining    = 0x00000000_00000002u64;
        const WriteThrough      = 0x00000000_00000004u64;
        const Writeback         = 0x00000000_00000008u64;
        const UncachedExport = 0x00000000_00000010u64;
        const WriteProtect      = 0x00000000_00001000u64;

        // Memory Access Attributes
        const ReadProtect       = 0x00000000_00002000u64;   // Maps to Present bit on X64
        const ExecuteProtect    = 0x00000000_00004000u64;   // Maps to NX bit on X64
        const ReadOnly          = 0x00000000_00020000u64;   // Maps to Read/Write bit on X64
        const Supervisor        = 0x00000000_00040000u64;   // Maps to User/Supervisor bit on X64

        const CacheAttributesMask = Self::Uncached.bits() |
                                   Self::WriteCombining.bits() |
                                   Self::WriteThrough.bits() |
                                   Self::Writeback.bits() |
                                   Self::UncachedExport.bits() |
                                   Self::WriteProtect.bits();

        #[cfg(all(feature = "supervisor", target_arch = "x86_64"))]
        const AccessAttributesMask = Self::ReadProtect.bits() |
                                    Self::ExecuteProtect.bits() |
                                    Self::ReadOnly.bits() |
                                    Self::Supervisor.bits();
        #[cfg(not(all(feature = "supervisor", target_arch = "x86_64")))]
        const AccessAttributesMask = Self::ReadProtect.bits() |
                                    Self::ExecuteProtect.bits() |
                                    Self::ReadOnly.bits();
    }
}

/// A struct representing a mapped page table entry, self-mapped or zero-VA are excluded.
///
/// The entry is either a leaf that maps memory or, when not iterating leaf only,
/// a table entry that points to a child page table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedRegion {
    /// The raw value of the page table entry.
    pub entry: u64,
    /// True for a leaf entry that maps memory, false for a table entry.
    pub is_leaf: bool,
    /// The starting virtual address covered by the entry, in canonical form.
    pub va: u64,
    /// The physical address the leaf maps to, or the child table base address.
    pub pa: u64,
    /// The size of the virtual address range covered by the entry, in bytes.
    pub size: u64,
    /// The effective memory attributes for the entry, including restrictions
    /// inherited from parent table entries. For a table entry these are the
    /// restrictions it passes down to its children.
    pub attributes: MemoryAttributes,
}

/// PageTable trait is implemented by all concrete page table implementations
/// and provides the interface for managing page tables.
#[cfg_attr(feature = "mockall", mockall::automock)]
pub trait PageTable {
    /// Function to identity map the designated memory region with the provided
    /// attributes. The requested memory region will be mapped with the specified
    /// attributes, regardless of the current mapping state of the region.
    ///
    /// ## Arguments
    /// * `address` - The memory address to map. VA == PA
    /// * `size` - The memory size to map.
    /// * `attributes` - The memory attributes to map. The acceptable
    ///   input will be ExecuteProtect, ReadOnly, as well as Uncached,
    ///   WriteCombining, WriteThrough, Writeback, UncachedExport
    ///   Compatible attributes can be "ORed"
    ///
    /// ## Errors
    /// * Returns `Ok(())` if successful else `Err(PtError)` if failed
    fn map_memory_region(&mut self, address: u64, size: u64, attributes: MemoryAttributes) -> Result<(), PtError>;

    /// Function to map the designated VA to the specified PA with the provided
    /// attributes. The requested memory region will be mapped with the specified
    /// attributes, regardless of the current mapping state of the region.
    ///
    /// ## Arguments
    /// * `va` - The virtual address to map.
    /// * `pa` - The physical address to map.
    /// * `size` - The memory size to map.
    /// * `attributes` - The memory attributes to map. The acceptable
    ///   input will be ExecuteProtect, ReadOnly, as well as Uncached,
    ///   WriteCombining, WriteThrough, Writeback, UncachedExport
    ///   Compatible attributes can be "ORed"
    ///
    /// ## Errors
    /// * Returns `Ok(())` if successful else `Err(PtError)` if failed
    fn map_aliased_memory_region(
        &mut self,
        va: u64,
        pa: u64,
        size: u64,
        attributes: MemoryAttributes,
    ) -> Result<(), PtError>;

    /// Function to unmap the memory region provided by the caller. The
    /// requested memory region must be fully mapped prior to this call. The
    /// entire region does not need to have the same mapping state in order
    /// to unmap it. This API works for either identity mapped or aliased mappings.
    ///
    /// ## Arguments
    /// * `address` - The memory address to unmap.
    /// * `size` - The memory size to map.
    ///
    /// ## Errors
    /// * Returns `Ok(())` if successful else `Err(PtError)` if failed
    fn unmap_memory_region(&mut self, address: u64, size: u64) -> Result<(), PtError>;

    /// Function to install the page table from this page table instance.
    ///
    /// ## Errors
    /// * Returns `Ok(())` if successful else `Err(PtError)` if failed
    fn install_page_table(&mut self) -> Result<(), PtError>;

    /// Function to query the mapping status and return attribute of supplied
    /// memory region if it is properly and consistently mapped.
    ///
    /// ## Arguments
    /// * `address` - The memory address to query.
    /// * `size` - The memory size to query.
    ///
    /// ## Returns
    /// Returns memory attributes
    ///
    /// ## Errors
    /// * Returns `Ok(MemoryAttributes)` if successful else `Err(PtError)` if failed
    fn query_memory_region(&self, address: u64, size: u64) -> Result<MemoryAttributes, PtError>;

    /// Function to dump memory ranges with their attributes. It uses current
    /// cr3 as the base. This function can be used from
    /// `test_dump_page_tables()` test case
    ///
    /// ## Arguments
    /// * `address` - The memory address to map.
    /// * `size` - The memory size to map.
    fn dump_page_tables(&self, address: u64, size: u64) -> Result<(), PtError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagingType {
    // 5-level paging.
    Paging5Level,
    // 4-level paging.
    Paging4Level,
}

impl PagingType {
    /// Gets the numbers of bits used for linear address space in this paging type.
    pub(crate) const fn linear_address_bits(self) -> u64 {
        match self {
            // Note: AArch64 5-level paging (FEAT_LPA2) uses 52-bit VA with 16 root entries, but since that configuration
            //       is only supported for reading existing page tables, leave 57 for simplicity.
            PagingType::Paging5Level => 57,
            PagingType::Paging4Level => 48,
        }
    }
}
