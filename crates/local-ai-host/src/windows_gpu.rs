//! Read-only DXGI adapter identities and dedicated-memory capacity. These are
//! not per-process budgets, global usage estimates, or model-fit guarantees.
//! ABI follows the installed Windows SDK dxgi.h IDXGIFactory1/IDXGIAdapter1.
use std::{ffi::c_void, io, ptr::NonNull};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GpuAdapter {
    pub name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub subsystem_id: u32,
    pub revision: u32,
    pub luid_high: u32,
    pub luid_low: u32,
    pub dedicated_video_bytes: u64,
    pub shared_system_bytes: u64,
    pub software: bool,
}
impl GpuAdapter {
    pub fn counter_identity(&self) -> String {
        format!(
            "luid_0x{:08x}_0x{:08x}_phys_0",
            self.luid_high, self.luid_low
        )
    }
}
#[repr(C)]
struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}
const FACTORY_IID: Guid = Guid {
    a: 0x770aae78,
    b: 0xf26f,
    c: 0x4dba,
    d: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
};
#[repr(C)]
#[derive(Default)]
struct Luid {
    low: u32,
    high: i32,
}
#[repr(C)]
struct Description {
    name: [u16; 128],
    vendor: u32,
    device: u32,
    subsystem: u32,
    revision: u32,
    dedicated_video: usize,
    dedicated_system: usize,
    shared_system: usize,
    luid: Luid,
    flags: u32,
}
type Release = unsafe extern "system" fn(*mut c_void) -> u32;
#[repr(C)]
struct UnknownTable {
    prefix: [usize; 2],
    release: Release,
}
#[repr(C)]
struct FactoryTable {
    prefix: [usize; 2],
    release: Release,
    inherited: [usize; 9],
    enumerate: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32,
}
#[repr(C)]
struct AdapterTable {
    prefix: [usize; 2],
    release: Release,
    inherited: [usize; 7],
    description: unsafe extern "system" fn(*mut c_void, *mut Description) -> i32,
}
#[link(name = "dxgi")]
unsafe extern "system" {
    fn CreateDXGIFactory1(iid: *const Guid, result: *mut *mut c_void) -> i32;
}
struct Com(NonNull<c_void>);
impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: Every Com here owns one successful DXGI COM reference. All
        // DXGI interfaces have the IUnknown prefix and its Release slot.
        unsafe {
            let table = *(self.0.as_ptr().cast::<*const UnknownTable>());
            ((*table).release)(self.0.as_ptr());
        }
    }
}
fn failure(operation: &str, code: i32) -> io::Error {
    io::Error::other(format!("{operation} failed with HRESULT {code:#010x}"))
}
pub fn adapters() -> io::Result<Vec<GpuAdapter>> {
    let mut pointer = std::ptr::null_mut();
    // SAFETY: Exact IID and initialized out pointer; Windows owns the resulting
    // vtable. The successful returned reference is immediately RAII-owned.
    let result = unsafe { CreateDXGIFactory1(&FACTORY_IID, &mut pointer) };
    if result < 0 {
        return Err(failure("CreateDXGIFactory1", result));
    }
    let factory =
        Com(NonNull::new(pointer)
            .ok_or_else(|| io::Error::other("DXGI returned a null factory"))?);
    let mut output = Vec::new();
    for index in 0..=64 {
        let mut pointer = std::ptr::null_mut();
        // SAFETY: Factory was created with IID_IDXGIFactory1. Its vtable layout
        // is the SDK IUnknown/IDXGIObject/IDXGIFactory/IDXGIFactory1 layout.
        let result = unsafe {
            let table = *(factory.0.as_ptr().cast::<*const FactoryTable>());
            ((*table).enumerate)(factory.0.as_ptr(), index, &mut pointer)
        };
        if result == 0x887a0002u32 as i32 {
            return Ok(output);
        }
        if result < 0 {
            return Err(failure("EnumAdapters1", result));
        }
        let adapter = Com(NonNull::new(pointer)
            .ok_or_else(|| io::Error::other("DXGI returned a null adapter"))?);
        if index == 64 {
            return Err(io::Error::other("DXGI inventory exceeds 64 adapters"));
        }
        let mut desc = Description {
            name: [0; 128],
            vendor: 0,
            device: 0,
            subsystem: 0,
            revision: 0,
            dedicated_video: 0,
            dedicated_system: 0,
            shared_system: 0,
            luid: Luid::default(),
            flags: 0,
        };
        // SAFETY: EnumAdapters1 returns IDXGIAdapter1; Description uses its
        // exact SDK C layout including pointer-sized SIZE_T capacity fields.
        let result = unsafe {
            let table = *(adapter.0.as_ptr().cast::<*const AdapterTable>());
            ((*table).description)(adapter.0.as_ptr(), &mut desc)
        };
        if result < 0 {
            return Err(failure("GetDesc1", result));
        }
        let end = desc
            .name
            .iter()
            .position(|n| *n == 0)
            .unwrap_or(desc.name.len());
        output.push(GpuAdapter {
            name: String::from_utf16_lossy(&desc.name[..end]),
            vendor_id: desc.vendor,
            device_id: desc.device,
            subsystem_id: desc.subsystem,
            revision: desc.revision,
            luid_high: desc.luid.high as u32,
            luid_low: desc.luid.low,
            dedicated_video_bytes: desc.dedicated_video as u64,
            shared_system_bytes: desc.shared_system as u64,
            software: desc.flags & 2 != 0,
        });
    }
    unreachable!("bounded adapter loop returns at final index")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_dxgi_inventory_reports_bounded_exact_capacities_without_compute() {
        assert_eq!(
            std::mem::offset_of!(FactoryTable, enumerate),
            12 * std::mem::size_of::<usize>()
        );
        assert_eq!(
            std::mem::offset_of!(AdapterTable, description),
            10 * std::mem::size_of::<usize>()
        );
        let values = adapters().unwrap();
        assert!(values.len() <= 64);
        let mut ids = std::collections::BTreeSet::new();
        for gpu in values {
            assert!(ids.insert((gpu.luid_high, gpu.luid_low)));
            assert!(!gpu.name.is_empty());
            println!(
                "GPU {} vendor={:04x} device={:04x} subsystem={:08x} dedicated_bytes={} shared_system_bytes={} software={} identity={}",
                gpu.name,
                gpu.vendor_id,
                gpu.device_id,
                gpu.subsystem_id,
                gpu.dedicated_video_bytes,
                gpu.shared_system_bytes,
                gpu.software,
                gpu.counter_identity()
            );
        }
    }
}
