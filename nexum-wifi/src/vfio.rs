//! Pure-Rust Linux VFIO PCI + Intel VT-d Type1v2 IOMMU transport.
//!
//! Provides hardware-isolated DMA buffers (`DmaBuffer`) and volatile PCIe BAR0 MMIO (`MmioBar`)
//! with zero kernel Wi-Fi modules (`iwlwifi`/`iwlmvm`/`mac80211`/`cfg80211` completely absent).
//! The AX201 Wi-Fi NIC can ONLY DMA into IOVA ranges explicitly mapped via `VFIO_IOMMU_MAP_DMA`.

use anyhow::{Context, Result, anyhow, bail};
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{debug, info, warn};

// Linux <linux/vfio.h> constants (ABI stable across all Linux kernels)
const VFIO_API_VERSION: i32 = 0;
const VFIO_TYPE1V2_IOMMU: libc::c_ulong = 3;

// _IO(';', 100 + n) = (';' << 8) | (100 + n) = 0x3b64 + n
const VFIO_GET_API_VERSION: libc::c_ulong = 0x3b64;
const VFIO_CHECK_EXTENSION: libc::c_ulong = 0x3b65;
const VFIO_SET_IOMMU: libc::c_ulong = 0x3b66;
const VFIO_GROUP_GET_STATUS: libc::c_ulong = 0x3b67;
const VFIO_GROUP_SET_CONTAINER: libc::c_ulong = 0x3b68;
const VFIO_GROUP_GET_DEVICE_FD: libc::c_ulong = 0x3b6a;
const VFIO_DEVICE_GET_INFO: libc::c_ulong = 0x3b6b;
const VFIO_DEVICE_GET_REGION_INFO: libc::c_ulong = 0x3b6c;
const VFIO_DEVICE_SET_IRQS: libc::c_ulong = 0x3b6e;
const VFIO_DEVICE_RESET: libc::c_ulong = 0x3b6f;
const VFIO_IOMMU_MAP_DMA: libc::c_ulong = 0x3b71;
const VFIO_IOMMU_UNMAP_DMA: libc::c_ulong = 0x3b72;

const VFIO_GROUP_FLAGS_VIABLE: u32 = 1 << 0;
const VFIO_GROUP_FLAGS_CONTAINER_SET: u32 = 1 << 1;

const VFIO_DMA_MAP_FLAG_READ: u32 = 1 << 0;
const VFIO_DMA_MAP_FLAG_WRITE: u32 = 1 << 1;

pub const VFIO_PCI_BAR0_REGION_INDEX: u32 = 0;
pub const VFIO_PCI_CONFIG_REGION_INDEX: u32 = 7;

const VFIO_PCI_MSIX_IRQ_INDEX: u32 = 2;
const VFIO_IRQ_SET_DATA_EVENTFD: u32 = 1 << 2;
const VFIO_IRQ_SET_ACTION_TRIGGER: u32 = 1 << 5;

const PCI_COMMAND_OFFSET: u64 = 0x04;
const PCI_COMMAND_MEMORY: u16 = 0x0002;
const PCI_COMMAND_MASTER: u16 = 0x0004;
const PCI_COMMAND_INTX_DISABLE: u16 = 0x0400;

/// Start IOVA allocator at 256 MiB and advance page-aligned below 4 GiB so every DMA buffer
/// satisfies Intel AX201's 36-bit DMA mask and never crosses a 4 GiB boundary.
const IOVA_BASE: u64 = 0x1000_0000;
const IOVA_LIMIT: u64 = 0xF000_0000;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct VfioGroupStatus {
    argsz: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct VfioDeviceInfo {
    argsz: u32,
    flags: u32,
    num_regions: u32,
    num_irqs: u32,
    cap_offset: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct VfioRegionInfo {
    argsz: u32,
    flags: u32,
    index: u32,
    cap_offset: u32,
    size: u64,
    offset: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct VfioIommuType1DmaMap {
    argsz: u32,
    flags: u32,
    vaddr: u64,
    iova: u64,
    size: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct VfioIommuType1DmaUnmap {
    argsz: u32,
    flags: u32,
    iova: u64,
    size: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct VfioIrqSetHeader {
    argsz: u32,
    flags: u32,
    index: u32,
    start: u32,
    count: u32,
}

/// Resolve the Linux IOMMU group number for a PCI device (e.g. `"0000:00:14.3"` -> `10`).
pub fn pci_iommu_group(pci_addr: &str) -> Result<u32> {
    let link = Path::new("/sys/bus/pci/devices")
        .join(pci_addr)
        .join("iommu_group");
    let target = std::fs::read_link(&link).with_context(|| {
        format!(
            "Failed reading IOMMU group symlink {} (is Intel VT-d enabled?)",
            link.display()
        )
    })?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("Invalid IOMMU group path {}", target.display()))?;
    name.parse::<u32>()
        .with_context(|| format!("Non-numeric IOMMU group '{name}'"))
}

/// Read PCI vendor/device ID from sysfs before opening VFIO.
pub fn pci_vendor_device(pci_addr: &str) -> Result<(u16, u16)> {
    let base = Path::new("/sys/bus/pci/devices").join(pci_addr);
    let read_hex = |name: &str| -> Result<u16> {
        let txt = std::fs::read_to_string(base.join(name))
            .with_context(|| format!("Failed reading {}/{name}", base.display()))?;
        let trimmed = txt.trim().trim_start_matches("0x");
        u16::from_str_radix(trimmed, 16).with_context(|| format!("Invalid hex '{txt}'"))
    };
    Ok((read_hex("vendor")?, read_hex("device")?))
}

struct ContainerInner {
    fd: File,
    next_iova: AtomicU64,
    active_mappings: AtomicU64,
    free_ranges: Mutex<Vec<(u64, u64)>>,
}

impl ContainerInner {
    fn map_dma(&self, vaddr: u64, size: u64, device_writable: bool) -> Result<u64> {
        let aligned = (size + 4095) & !4095;
        let recycled = {
            let mut free = self.free_ranges.lock().unwrap();
            free.iter()
                .position(|&(_, sz)| sz == aligned)
                .map(|idx| free.swap_remove(idx).0)
        };
        let iova = if let Some(addr) = recycled {
            addr
        } else {
            let addr = self.next_iova.fetch_add(aligned, Ordering::SeqCst);
            if addr.saturating_add(aligned) > IOVA_LIMIT {
                bail!("VT-d IOVA arena exhausted (requested {aligned} bytes at 0x{addr:x})");
            }
            addr
        };
        let flags = if device_writable {
            VFIO_DMA_MAP_FLAG_READ | VFIO_DMA_MAP_FLAG_WRITE
        } else {
            VFIO_DMA_MAP_FLAG_READ
        };
        let map = VfioIommuType1DmaMap {
            argsz: std::mem::size_of::<VfioIommuType1DmaMap>() as u32,
            flags,
            vaddr,
            iova,
            size: aligned,
        };
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), VFIO_IOMMU_MAP_DMA, &map) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            self.free_ranges.lock().unwrap().push((iova, aligned));
            bail!("VFIO_IOMMU_MAP_DMA(iova=0x{iova:x}, size={aligned}, rw={device_writable}) failed: {err}");
        }
        self.active_mappings.fetch_add(1, Ordering::SeqCst);
        Ok(iova)
    }

    fn unmap_dma(&self, iova: u64, size: u64) {
        let aligned = (size + 4095) & !4095;
        let unmap = VfioIommuType1DmaUnmap {
            argsz: std::mem::size_of::<VfioIommuType1DmaUnmap>() as u32,
            flags: 0,
            iova,
            size: aligned,
        };
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), VFIO_IOMMU_UNMAP_DMA, &unmap) };
        if rc < 0 {
            warn!(
                iova = format_args!("0x{iova:x}"),
                size = aligned,
                err = %std::io::Error::last_os_error(),
                "VFIO_IOMMU_UNMAP_DMA failed; withholding IOVA from recycling"
            );
            self.active_mappings.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let prev = self.active_mappings.fetch_sub(1, Ordering::SeqCst);
        let mut free = self.free_ranges.lock().unwrap();
        if prev == 1 {
            // All DMA buffers unmapped (e.g. between firmware cycles): reset bump arena cleanly!
            free.clear();
            self.next_iova.store(IOVA_BASE, Ordering::SeqCst);
        } else if free.len() < 1024 {
            free.push((iova, aligned));
        }
    }
}

/// Page-aligned anonymous memory buffer mapped into the AX201's Intel VT-d IOMMU domain.
/// Automatically unmapped from the IOMMU and `munmap`'d on Drop.
pub struct DmaBuffer {
    container: Arc<ContainerInner>,
    ptr: NonNull<u8>,
    len: usize,
    alloc_len: usize,
    iova: u64,
}

unsafe impl Send for DmaBuffer {}
unsafe impl Sync for DmaBuffer {}

impl DmaBuffer {
    pub fn iova(&self) -> u64 {
        self.iova
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }
}

impl Drop for DmaBuffer {
    fn drop(&mut self) {
        self.container.unmap_dma(self.iova, self.alloc_len as u64);
        // Zeroize DMA pages after VT-d unmap & before returning RAM to the OS (clears keys/packets)
        unsafe {
            let slice = std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.alloc_len);
            zeroize::Zeroize::zeroize(slice);
            libc::munmap(self.ptr.as_ptr().cast(), self.alloc_len);
        }
    }
}

/// Safe volatile MMIO view over PCIe BAR0 (16 KiB on Intel AX201).
pub struct MmioBar {
    ptr: NonNull<u8>,
    len: usize,
}

unsafe impl Send for MmioBar {}
unsafe impl Sync for MmioBar {}

impl MmioBar {
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn read32(&self, offset: usize) -> u32 {
        assert!(
            offset + 4 <= self.len && offset % 4 == 0,
            "MMIO read32 out of bounds or unaligned: 0x{offset:x} (bar len 0x{:x})",
            self.len
        );
        unsafe { std::ptr::read_volatile(self.ptr.as_ptr().add(offset) as *const u32) }
    }

    #[inline]
    pub fn write32(&self, offset: usize, val: u32) {
        assert!(
            offset + 4 <= self.len && offset % 4 == 0,
            "MMIO write32 out of bounds or unaligned: 0x{offset:x} (bar len 0x{:x})",
            self.len
        );
        unsafe {
            std::ptr::write_volatile(self.ptr.as_ptr().add(offset) as *mut u32, val);
        }
    }

    #[inline]
    pub fn write8(&self, offset: usize, val: u8) {
        assert!(
            offset < self.len,
            "MMIO write8 out of bounds: 0x{offset:x} (bar len 0x{:x})",
            self.len
        );
        unsafe {
            std::ptr::write_volatile(self.ptr.as_ptr().add(offset), val);
        }
    }

    #[inline]
    pub fn write64(&self, offset: usize, val: u64) {
        self.write32(offset, val as u32);
        self.write32(offset + 4, (val >> 32) as u32);
    }

    #[inline]
    pub fn set_bits(&self, offset: usize, mask: u32) {
        let v = self.read32(offset);
        self.write32(offset, v | mask);
    }

    #[inline]
    pub fn clear_bits(&self, offset: usize, mask: u32) {
        let v = self.read32(offset);
        self.write32(offset, v & !mask);
    }
}

impl Drop for MmioBar {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

/// Active VFIO-bound PCIe device with VT-d IOMMU container and mapped BAR0.
pub struct VfioPciDevice {
    pci_addr: String,
    group_id: u32,
    container: Arc<ContainerInner>,
    _group_fd: File,
    device_fd: OwnedFd,
    config_offset: u64,
    bar0: MmioBar,
}

impl VfioPciDevice {
    /// Open a PCIe device already bound to `vfio-pci` (e.g. `"0000:00:14.3"` in IOMMU Group 10),
    /// attach VT-d Type1v2 IOMMU, enable PCI Bus Master + Memory Space, and map BAR0.
    pub fn open(pci_addr: &str) -> Result<Self> {
        let group_id = pci_iommu_group(pci_addr)?;
        let container_fd = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/vfio/vfio")
            .context("Failed opening /dev/vfio/vfio (is vfio-pci loaded and DeviceAllow granted?)")?;

        let api_ver = unsafe { libc::ioctl(container_fd.as_raw_fd(), VFIO_GET_API_VERSION) };
        if api_ver != VFIO_API_VERSION {
            bail!("Unexpected VFIO API version {api_ver} (expected {VFIO_API_VERSION})");
        }
        let has_type1v2 = unsafe {
            libc::ioctl(
                container_fd.as_raw_fd(),
                VFIO_CHECK_EXTENSION,
                VFIO_TYPE1V2_IOMMU,
            )
        };
        if has_type1v2 <= 0 {
            bail!("Kernel does not support VFIO_TYPE1V2_IOMMU");
        }

        let group_path = format!("/dev/vfio/{group_id}");
        let group_fd = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&group_path)
            .with_context(|| {
                format!(
                    "Failed opening {group_path} (is {pci_addr} bound to vfio-pci?)"
                )
            })?;

        let mut grp_status = VfioGroupStatus {
            argsz: std::mem::size_of::<VfioGroupStatus>() as u32,
            flags: 0,
        };
        if unsafe { libc::ioctl(group_fd.as_raw_fd(), VFIO_GROUP_GET_STATUS, &mut grp_status) } < 0
        {
            bail!(
                "VFIO_GROUP_GET_STATUS failed: {}",
                std::io::Error::last_os_error()
            );
        }
        if (grp_status.flags & VFIO_GROUP_FLAGS_VIABLE) == 0 {
            bail!(
                "IOMMU group {group_id} is not viable (all devices in group must be bound to vfio-pci)"
            );
        }

        let cfd: i32 = container_fd.as_raw_fd();
        if unsafe { libc::ioctl(group_fd.as_raw_fd(), VFIO_GROUP_SET_CONTAINER, &cfd) } < 0 {
            bail!(
                "VFIO_GROUP_SET_CONTAINER failed: {}",
                std::io::Error::last_os_error()
            );
        }
        if unsafe { libc::ioctl(container_fd.as_raw_fd(), VFIO_SET_IOMMU, VFIO_TYPE1V2_IOMMU) } < 0
        {
            bail!(
                "VFIO_SET_IOMMU(TYPE1V2) failed: {}",
                std::io::Error::last_os_error()
            );
        }

        // Verify container attached
        grp_status.flags = 0;
        let _ = unsafe { libc::ioctl(group_fd.as_raw_fd(), VFIO_GROUP_GET_STATUS, &mut grp_status) };
        debug!(
            group_id,
            flags = format_args!("0x{:x}", grp_status.flags),
            container_set = (grp_status.flags & VFIO_GROUP_FLAGS_CONTAINER_SET) != 0,
            "VFIO IOMMU group ready"
        );

        let c_addr = std::ffi::CString::new(pci_addr)?;
        let dev_raw =
            unsafe { libc::ioctl(group_fd.as_raw_fd(), VFIO_GROUP_GET_DEVICE_FD, c_addr.as_ptr()) };
        if dev_raw < 0 {
            bail!(
                "VFIO_GROUP_GET_DEVICE_FD({pci_addr}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let device_fd = unsafe { OwnedFd::from_raw_fd(dev_raw) };

        let mut dev_info = VfioDeviceInfo {
            argsz: std::mem::size_of::<VfioDeviceInfo>() as u32,
            ..Default::default()
        };
        if unsafe { libc::ioctl(device_fd.as_raw_fd(), VFIO_DEVICE_GET_INFO, &mut dev_info) } < 0 {
            bail!(
                "VFIO_DEVICE_GET_INFO failed: {}",
                std::io::Error::last_os_error()
            );
        }
        info!(
            pci_addr,
            group_id,
            regions = dev_info.num_regions,
            irqs = dev_info.num_irqs,
            "Opened VFIO PCIe device under VT-d IOMMU isolation"
        );

        let cfg_region = Self::region_info(device_fd.as_raw_fd(), VFIO_PCI_CONFIG_REGION_INDEX)?;
        let bar0_region = Self::region_info(device_fd.as_raw_fd(), VFIO_PCI_BAR0_REGION_INDEX)?;
        if bar0_region.size == 0 {
            bail!("PCI BAR0 size is 0 on {pci_addr}");
        }

        // Map PCIe BAR0 MMIO space
        let map_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                bar0_region.size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                device_fd.as_raw_fd(),
                bar0_region.offset as libc::off_t,
            )
        };
        if map_ptr == libc::MAP_FAILED {
            bail!(
                "mmap BAR0 (size=0x{:x}) failed: {}",
                bar0_region.size,
                std::io::Error::last_os_error()
            );
        }
        let bar0 = MmioBar {
            ptr: NonNull::new(map_ptr.cast()).expect("mmap returned null"),
            len: bar0_region.size as usize,
        };

        let dev = Self {
            pci_addr: pci_addr.to_string(),
            group_id,
            container: Arc::new(ContainerInner {
                fd: container_fd,
                next_iova: AtomicU64::new(IOVA_BASE),
                active_mappings: AtomicU64::new(0),
                free_ranges: Mutex::new(Vec::new()),
            }),
            _group_fd: group_fd,
            device_fd,
            config_offset: cfg_region.offset,
            bar0,
        };

        // Enable PCIe Memory Space + Bus Master (required for DMA) and mask legacy INTx
        let mut cmd = dev.read_config_u16(PCI_COMMAND_OFFSET)?;
        cmd |= PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER | PCI_COMMAND_INTX_DISABLE;
        dev.write_config_u16(PCI_COMMAND_OFFSET, cmd)?;
        debug!(
            pci_cmd = format_args!("0x{:04x}", cmd),
            bar0_len = format_args!("0x{:x}", dev.bar0.len()),
            "Enabled PCIe Bus Master + Memory Space and mapped BAR0"
        );

        Ok(dev)
    }

    fn region_info(dev_fd: RawFd, index: u32) -> Result<VfioRegionInfo> {
        let mut info = VfioRegionInfo {
            argsz: std::mem::size_of::<VfioRegionInfo>() as u32,
            index,
            ..Default::default()
        };
        if unsafe { libc::ioctl(dev_fd, VFIO_DEVICE_GET_REGION_INFO, &mut info) } < 0 {
            bail!(
                "VFIO_DEVICE_GET_REGION_INFO({index}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(info)
    }

    pub fn pci_addr(&self) -> &str {
        &self.pci_addr
    }

    pub fn group_id(&self) -> u32 {
        self.group_id
    }

    pub fn bar0(&self) -> &MmioBar {
        &self.bar0
    }

    /// Issue a clean PCIe Function Level Reset (FLR) via VFIO.
    pub fn reset(&self) -> Result<()> {
        if unsafe { libc::ioctl(self.device_fd.as_raw_fd(), VFIO_DEVICE_RESET) } < 0 {
            bail!(
                "VFIO_DEVICE_RESET failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    pub fn read_config_u16(&self, reg: u64) -> Result<u16> {
        let mut buf = [0u8; 2];
        let n = unsafe {
            libc::pread(
                self.device_fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                2,
                (self.config_offset + reg) as libc::off_t,
            )
        };
        if n != 2 {
            bail!("PCI config pread(0x{reg:x}) failed");
        }
        Ok(u16::from_le_bytes(buf))
    }

    pub fn write_config_u16(&self, reg: u64, val: u16) -> Result<()> {
        let buf = val.to_le_bytes();
        let n = unsafe {
            libc::pwrite(
                self.device_fd.as_raw_fd(),
                buf.as_ptr().cast(),
                2,
                (self.config_offset + reg) as libc::off_t,
            )
        };
        if n != 2 {
            bail!("PCI config pwrite(0x{reg:x}) failed");
        }
        Ok(())
    }

    /// Allocate a zeroed, page-aligned DMA buffer mapped READ+WRITE into the Intel VT-d IOMMU.
    pub fn alloc_dma(&self, len: usize) -> Result<DmaBuffer> {
        self.alloc_dma_with_flags(len, true)
    }

    /// Allocate a zeroed, page-aligned DMA buffer mapped **device-read-only** (`VFIO_DMA_MAP_FLAG_READ`)
    /// into the Intel VT-d IOMMU. The host CPU can still write to it, while VT-d hardware blocks
    /// compromised NIC firmware from modifying these pages via DMA!
    pub fn alloc_dma_ro(&self, len: usize) -> Result<DmaBuffer> {
        self.alloc_dma_with_flags(len, false)
    }

    fn alloc_dma_with_flags(&self, len: usize, device_writable: bool) -> Result<DmaBuffer> {
        if len == 0 {
            bail!("Cannot allocate 0-byte DMA buffer");
        }
        let alloc_len = (len + 4095) & !4095;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                alloc_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            bail!(
                "Anonymous mmap({alloc_len}) for DMA failed: {}",
                std::io::Error::last_os_error()
            );
        }
        // Exclude DMA buffers (which hold transient CCMP keys & decrypted frames) from core dumps
        unsafe {
            libc::madvise(ptr, alloc_len, libc::MADV_DONTDUMP);
        }
        let iova = match self
            .container
            .map_dma(ptr as u64, alloc_len as u64, device_writable)
        {
            Ok(iova) => iova,
            Err(e) => {
                unsafe {
                    libc::munmap(ptr, alloc_len);
                }
                return Err(e);
            }
        };
        Ok(DmaBuffer {
            container: Arc::clone(&self.container),
            ptr: NonNull::new(ptr.cast()).expect("mmap returned null"),
            len,
            alloc_len,
            iova,
        })
    }

    /// Wire MSI-X vector `0..count` to Linux `eventfd` descriptors so async Rust can `epoll`
    /// hardware interrupts without polling.
    pub fn enable_msix_eventfds(&self, count: u32) -> Result<Vec<OwnedFd>> {
        let mut fds = Vec::with_capacity(count as usize);
        let mut raw_fds = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if efd < 0 {
                bail!("eventfd() failed: {}", std::io::Error::last_os_error());
            }
            raw_fds.push(efd);
            fds.push(unsafe { OwnedFd::from_raw_fd(efd) });
        }

        let total_size =
            std::mem::size_of::<VfioIrqSetHeader>() + std::mem::size_of::<i32>() * raw_fds.len();
        let mut buf = vec![0u8; total_size];
        let hdr = VfioIrqSetHeader {
            argsz: total_size as u32,
            flags: VFIO_IRQ_SET_DATA_EVENTFD | VFIO_IRQ_SET_ACTION_TRIGGER,
            index: VFIO_PCI_MSIX_IRQ_INDEX,
            start: 0,
            count,
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&hdr as *const VfioIrqSetHeader).cast::<u8>(),
                buf.as_mut_ptr(),
                std::mem::size_of::<VfioIrqSetHeader>(),
            );
            std::ptr::copy_nonoverlapping(
                raw_fds.as_ptr().cast::<u8>(),
                buf.as_mut_ptr()
                    .add(std::mem::size_of::<VfioIrqSetHeader>()),
                raw_fds.len() * std::mem::size_of::<i32>(),
            );
        }

        if unsafe { libc::ioctl(self.device_fd.as_raw_fd(), VFIO_DEVICE_SET_IRQS, buf.as_ptr()) }
            < 0
        {
            bail!(
                "VFIO_DEVICE_SET_IRQS(MSIX, count={count}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        info!(count, "Armed MSI-X interrupt eventfds via VFIO");
        Ok(fds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vfio_abi_struct_sizes_match_linux_uapi() {
        assert_eq!(std::mem::size_of::<VfioGroupStatus>(), 8);
        assert_eq!(std::mem::size_of::<VfioDeviceInfo>(), 24);
        assert_eq!(std::mem::size_of::<VfioRegionInfo>(), 32);
        assert_eq!(std::mem::size_of::<VfioIommuType1DmaMap>(), 32);
        assert_eq!(std::mem::size_of::<VfioIommuType1DmaUnmap>(), 24);
        assert_eq!(std::mem::size_of::<VfioIrqSetHeader>(), 20);
    }
}
