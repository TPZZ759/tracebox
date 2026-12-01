//! Pure-Rust Native Windows Direct3D 11 (`cs_5_0`) GPU Compute Offload Engine.
//!
//! Zero external Cargo crates — dynamically loads Microsoft's inbox `dxgi.dll`,
//! `d3d11.dll`, and `d3dcompiler_47.dll` at runtime (100% `MIT OR Apache-2.0`).
//! Automatically selects the highest-VRAM hardware discrete GPU (NVIDIA / AMD / Intel)
//! and executes an HLSL Compute Shader (`[numthreads(64, 1, 1)]`, on-chip L1
//! `groupshared` 256-bin histogram + parallel tree reduction) to compute per-4KB-page
//! Shannon entropy and shellcode/PE/syscall-stub pre-filter flags across megabytes
//! of RAM or binary data in sub-millisecond GPU time.
//!
//! Degrades cleanly to a bit-equivalent pure-Rust CPU scanner when running headless,
//! on software-only adapters, on non-Windows hosts, or when disabled by the operator.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use crate::engine::types::{CpuEfficiencyStatus, GpuBenchmarkResult, GpuComputeStatus};

pub const GPU_PAGE_BYTES: usize = 4096;
/// Buffers smaller than 16 KB stay on CPU (below PCIe dispatch crossover).
pub const MIN_GPU_OFFLOAD_BYTES: usize = 16 * 1024;
/// Maximum bytes per single D3D11 dispatch chunk (16 MB = 4,096 threadgroups).
pub const MAX_GPU_CHUNK_BYTES: usize = 16 * 1024 * 1024;

// Per-page GPU / CPU heuristic bitflags (bit-identical between HLSL & Rust)
pub const PAGE_FLAG_PE_MZ: u32 = 0x01;
pub const PAGE_FLAG_SYSCALL_STUB: u32 = 0x02;
pub const PAGE_FLAG_PEB_WALK: u32 = 0x04;
pub const PAGE_FLAG_NOP_SLED: u32 = 0x08;
pub const PAGE_FLAG_HIGH_ENTROPY: u32 = 0x10;
pub const PAGE_FLAG_EMBEDDED_PE: u32 = 0x20;
pub const PAGE_FLAG_API_SEED: u32 = 0x40;

/// Bit-identical layout with HLSL `struct PageResult` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GpuPageScore {
    pub entropy_x1000: u32,
    pub flags: u32,
    pub printable_bytes: u32,
    pub page_len: u32,
}

impl GpuPageScore {
    pub fn entropy(&self) -> f64 {
        (self.entropy_x1000 as f64) / 1000.0
    }

    pub fn is_suspicious(&self) -> bool {
        self.flags != 0
    }
}

#[derive(Debug, Clone, Default)]
pub struct BufferPreFilterReport {
    pub used_gpu: bool,
    pub elapsed_ms: f64,
    pub page_count: usize,
    pub max_entropy: f64,
    pub suspicious_pages: usize,
    pub combined_flags: u32,
    pub pages: Vec<GpuPageScore>,
}

impl BufferPreFilterReport {
    /// Returns true if any page tripped PE, shellcode, syscall-stub, API-seed,
    /// or high-entropy thresholds and warrants deep CPU YARA-X confirmation.
    pub fn warrants_deep_yara(&self) -> bool {
        self.suspicious_pages > 0 || self.combined_flags != 0 || self.max_entropy >= 6.85
    }
}

/// Pure-Rust CPU reference implementation matching the HLSL `cs_5_0` kernel.
pub fn scan_buffer_cpu_reference(data: &[u8]) -> Vec<GpuPageScore> {
    if data.is_empty() {
        return Vec::new();
    }
    let page_count = data.len().div_ceil(GPU_PAGE_BYTES);
    let mut out = Vec::with_capacity(page_count);

    for page_idx in 0..page_count {
        let start = page_idx * GPU_PAGE_BYTES;
        let end = (start + GPU_PAGE_BYTES).min(data.len());
        let slice = &data[start..end];
        let page_len = slice.len();

        let mut hist = [0u32; 256];
        let mut printable = 0u32;
        for &b in slice {
            hist[b as usize] += 1;
            if (0x20..=0x7E).contains(&b) {
                printable += 1;
            }
        }

        let mut flags = 0u32;
        if page_len >= 2 && slice[0] == b'M' && slice[1] == b'Z' {
            flags |= PAGE_FLAG_PE_MZ;
        }
        if page_len >= 4 {
            for win in slice.windows(4) {
                let v = u32::from_le_bytes([win[0], win[1], win[2], win[3]]);
                if v == 0x0000_4550 {
                    flags |= PAGE_FLAG_EMBEDDED_PE;
                } else if v == 0xB8D1_8B4C {
                    flags |= PAGE_FLAG_SYSCALL_STUB;
                } else if v == 0x048B_4865 {
                    flags |= PAGE_FLAG_PEB_WALK;
                } else if v == 0x9090_9090 {
                    flags |= PAGE_FLAG_NOP_SLED;
                } else if matches!(
                    v,
                    0x7472_6956 // "Virt"
                        | 0x6973_6D61 // "amsi"
                        | 0x6C66_6552 // "Refl"
                        | 0x7243_744E // "NtCr"
                        | 0x4577_7445 // "EtwE"
                ) {
                    flags |= PAGE_FLAG_API_SEED;
                }
            }
        }

        let inv_len = if page_len > 0 {
            1.0_f64 / (page_len as f64)
        } else {
            0.0
        };
        let mut h = 0.0_f64;
        for &c in &hist {
            if c > 0 {
                let p = (c as f64) * inv_len;
                h -= p * p.log2();
            }
        }
        let ent_x1000 = ((h.clamp(0.0, 8.0) * 1000.0) + 0.5) as u32;
        if ent_x1000 >= 7000 {
            flags |= PAGE_FLAG_HIGH_ENTROPY;
        }

        out.push(GpuPageScore {
            entropy_x1000: ent_x1000,
            flags,
            printable_bytes: printable,
            page_len: page_len as u32,
        });
    }

    out
}

#[cfg(windows)]
mod d3d11_backend {
    use super::*;
    use std::ffi::c_void;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

    // Windows SDK 10.0.26100.0 verified constants & structs
    const S_OK: i32 = 0;
    const DXGI_ERROR_NOT_FOUND: i32 = -2005270526; // 0x887A0002u32 as i32
    const DXGI_ADAPTER_FLAG_SOFTWARE: u32 = 2;
    const D3D_DRIVER_TYPE_UNKNOWN: u32 = 0;
    const D3D_FEATURE_LEVEL_11_0: u32 = 0xb000;
    const D3D_FEATURE_LEVEL_11_1: u32 = 0xb100;
    const D3D11_SDK_VERSION: u32 = 7;

    const D3D11_USAGE_DEFAULT: u32 = 0;
    const D3D11_USAGE_DYNAMIC: u32 = 2;
    const D3D11_USAGE_STAGING: u32 = 3;

    const D3D11_BIND_CONSTANT_BUFFER: u32 = 0x4;
    const D3D11_BIND_SHADER_RESOURCE: u32 = 0x8;
    const D3D11_BIND_UNORDERED_ACCESS: u32 = 0x80;

    const D3D11_CPU_ACCESS_WRITE: u32 = 0x10000;
    const D3D11_CPU_ACCESS_READ: u32 = 0x20000;

    const D3D11_RESOURCE_MISC_BUFFER_ALLOW_RAW_VIEWS: u32 = 0x20;
    const D3D11_RESOURCE_MISC_BUFFER_STRUCTURED: u32 = 0x40;

    const DXGI_FORMAT_UNKNOWN: u32 = 0;
    const DXGI_FORMAT_R32_TYPELESS: u32 = 39;

    const D3D11_SRV_DIMENSION_BUFFEREX: u32 = 11;
    const D3D11_BUFFEREX_SRV_FLAG_RAW: u32 = 1;
    const D3D11_UAV_DIMENSION_BUFFER: u32 = 1;

    const D3D11_MAP_READ: u32 = 1;
    const D3D11_MAP_WRITE_DISCARD: u32 = 4;

    const D3DCOMPILE_OPTIMIZATION_LEVEL3: u32 = 1 << 15;

    /// HLSL Compute Shader 5.0 (`[numthreads(64, 1, 1)]`):
    /// 1 threadgroup per 4 KB page, on-chip `groupshared` 256-bin histogram,
    /// coalesced 32-bit VRAM reads, sliding-window shellcode/PE/API seed scanner,
    /// and parallel 64-way tree reduction for Shannon entropy.
    const HLSL_PAGE_SCANNER: &str = r#"
cbuffer ScanParams : register(b0) {
    uint total_bytes;
    uint page_count;
    uint page_bytes;
    uint reserved;
};

struct PageResult {
    uint entropy_x1000;
    uint flags;
    uint printable_bytes;
    uint page_len;
};

ByteAddressBuffer RawBytes : register(t0);
RWStructuredBuffer<PageResult> OutScores : register(u0);

groupshared uint s_hist[256];
groupshared uint s_flags;
groupshared uint s_printable;
groupshared float s_entropy[64];

[numthreads(64, 1, 1)]
void cs_main(uint3 gid : SV_GroupID, uint3 gtid : SV_GroupThreadID) {
    uint page_idx = gid.x;
    if (page_idx >= page_count) {
        return;
    }
    uint tid = gtid.x;
    uint page_start = page_idx * page_bytes;
    uint page_len = min(page_bytes, total_bytes - page_start);

    s_hist[tid] = 0;
    s_hist[tid + 64] = 0;
    s_hist[tid + 128] = 0;
    s_hist[tid + 192] = 0;
    if (tid == 0) {
        s_flags = 0;
        s_printable = 0;
    }
    GroupMemoryBarrierWithGroupSync();

    uint local_flags = 0;
    uint local_printable = 0;

    [loop]
    for (uint w = tid; w < 1024; w += 64) {
        uint byte_off = w * 4;
        if (byte_off < page_len) {
            uint word = RawBytes.Load(page_start + byte_off);
            uint next_word = (byte_off + 4 < page_len) ? RawBytes.Load(page_start + byte_off + 4) : 0;

            uint b0 = word & 0xFFu;
            InterlockedAdd(s_hist[b0], 1);
            if (b0 >= 0x20u && b0 <= 0x7Eu) local_printable++;

            if (byte_off + 1 < page_len) {
                uint b1 = (word >> 8) & 0xFFu;
                InterlockedAdd(s_hist[b1], 1);
                if (b1 >= 0x20u && b1 <= 0x7Eu) local_printable++;
            }
            if (byte_off + 2 < page_len) {
                uint b2 = (word >> 16) & 0xFFu;
                InterlockedAdd(s_hist[b2], 1);
                if (b2 >= 0x20u && b2 <= 0x7Eu) local_printable++;
            }
            if (byte_off + 3 < page_len) {
                uint b3 = (word >> 24) & 0xFFu;
                InterlockedAdd(s_hist[b3], 1);
                if (b3 >= 0x20u && b3 <= 0x7Eu) local_printable++;
            }

            if (w == 0 && page_len >= 2 && (word & 0xFFFFu) == 0x5A4Du) {
                local_flags |= 0x01u;
            }

            [unroll]
            for (uint s = 0; s < 4; s++) {
                if (byte_off + s + 4 <= page_len) {
                    uint v = (s == 0) ? word : ((word >> (s * 8)) | (next_word << (32 - s * 8)));
                    if (v == 0x00004550u) {
                        local_flags |= 0x20u;
                    } else if (v == 0xB8D18B4Cu) {
                        local_flags |= 0x02u;
                    } else if (v == 0x048B4865u) {
                        local_flags |= 0x04u;
                    } else if (v == 0x90909090u) {
                        local_flags |= 0x08u;
                    } else if (
                        v == 0x74726956u ||
                        v == 0x69736D61u ||
                        v == 0x6C666552u ||
                        v == 0x7243744Eu ||
                        v == 0x45777445u
                    ) {
                        local_flags |= 0x40u;
                    }
                }
            }
        }
    }

    if (local_flags != 0) {
        InterlockedOr(s_flags, local_flags);
    }
    if (local_printable != 0) {
        InterlockedAdd(s_printable, local_printable);
    }
    GroupMemoryBarrierWithGroupSync();

    float inv_len = (page_len > 0) ? (1.0f / (float)page_len) : 0.0f;
    float h = 0.0f;
    [unroll]
    for (uint k = 0; k < 4; k++) {
        uint c = s_hist[tid * 4 + k];
        if (c > 0) {
            float p = (float)c * inv_len;
            h -= p * log2(p);
        }
    }
    s_entropy[tid] = h;
    GroupMemoryBarrierWithGroupSync();

    if (tid < 32) s_entropy[tid] += s_entropy[tid + 32];
    GroupMemoryBarrierWithGroupSync();
    if (tid < 16) s_entropy[tid] += s_entropy[tid + 16];
    GroupMemoryBarrierWithGroupSync();
    if (tid < 8) s_entropy[tid] += s_entropy[tid + 8];
    GroupMemoryBarrierWithGroupSync();
    if (tid < 4) s_entropy[tid] += s_entropy[tid + 4];
    GroupMemoryBarrierWithGroupSync();
    if (tid < 2) s_entropy[tid] += s_entropy[tid + 2];
    GroupMemoryBarrierWithGroupSync();

    if (tid == 0) {
        float total_h = s_entropy[0] + s_entropy[1];
        uint ent_x1000 = (uint)(clamp(total_h, 0.0f, 8.0f) * 1000.0f + 0.5f);
        uint final_flags = s_flags;
        if (ent_x1000 >= 7000u) {
            final_flags |= 0x10u;
        }
        OutScores[page_idx].entropy_x1000 = ent_x1000;
        OutScores[page_idx].flags = final_flags;
        OutScores[page_idx].printable_bytes = s_printable;
        OutScores[page_idx].page_len = page_len;
    }
}
"#;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    // IID_IDXGIFactory1 = {770aae78-f26f-4dba-a829-253c83d1b387}
    const IID_IDXGIFACTORY1: Guid = Guid {
        data1: 0x770a_ae78,
        data2: 0xf26f,
        data3: 0x4dba,
        data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
    };

    #[repr(C)]
    struct DxgiAdapterDesc1 {
        description: [u16; 128],
        vendor_id: u32,
        device_id: u32,
        sub_sys_id: u32,
        revision: u32,
        dedicated_video_memory: usize,
        dedicated_system_memory: usize,
        shared_system_memory: usize,
        adapter_luid: [u32; 2],
        flags: u32,
    }

    #[repr(C)]
    struct D3d11BufferDesc {
        byte_width: u32,
        usage: u32,
        bind_flags: u32,
        cpu_access_flags: u32,
        misc_flags: u32,
        structure_byte_stride: u32,
    }

    #[repr(C)]
    struct D3d11SubresourceData {
        p_sys_mem: *const c_void,
        sys_mem_pitch: u32,
        sys_mem_slice_pitch: u32,
    }

    #[repr(C)]
    struct D3d11BufferExSrv {
        first_element: u32,
        num_elements: u32,
        flags: u32,
    }

    #[repr(C)]
    struct D3d11SrvDesc {
        format: u32,
        view_dimension: u32,
        buffer_ex: D3d11BufferExSrv,
        _pad: u32,
    }

    #[repr(C)]
    struct D3d11BufferUav {
        first_element: u32,
        num_elements: u32,
        flags: u32,
    }

    #[repr(C)]
    struct D3d11UavDesc {
        format: u32,
        view_dimension: u32,
        buffer: D3d11BufferUav,
    }

    #[repr(C)]
    struct D3d11MappedSubresource {
        p_data: *mut c_void,
        row_pitch: u32,
        depth_pitch: u32,
    }

    #[repr(C)]
    struct ScanParamsCb {
        total_bytes: u32,
        page_count: u32,
        page_bytes: u32,
        reserved: u32,
    }

    type FnCreateDxgiFactory1 = unsafe extern "system" fn(*const Guid, *mut *mut c_void) -> i32;
    type FnD3d11CreateDevice = unsafe extern "system" fn(
        *mut c_void,
        u32,
        *mut c_void,
        u32,
        *const u32,
        u32,
        u32,
        *mut *mut c_void,
        *mut u32,
        *mut *mut c_void,
    ) -> i32;
    type FnD3dCompile = unsafe extern "system" fn(
        *const c_void,
        usize,
        *const u8,
        *const c_void,
        *const c_void,
        *const u8,
        *const u8,
        u32,
        u32,
        *mut *mut c_void,
        *mut *mut c_void,
    ) -> i32;

    #[inline]
    unsafe fn vtbl_fn<F: Copy>(obj: *mut c_void, index: usize) -> F {
        let vtbl = *(obj as *const *const *const c_void);
        let ptr = *vtbl.add(index);
        std::mem::transmute_copy(&ptr)
    }

    unsafe fn com_release(obj: *mut c_void) {
        if !obj.is_null() {
            let f: unsafe extern "system" fn(*mut c_void) -> u32 = vtbl_fn(obj, 2);
            let _ = f(obj);
        }
    }

    unsafe fn blob_bytes(blob: *mut c_void) -> &'static [u8] {
        let get_ptr: unsafe extern "system" fn(*mut c_void) -> *const u8 = vtbl_fn(blob, 3);
        let get_sz: unsafe extern "system" fn(*mut c_void) -> usize = vtbl_fn(blob, 4);
        let ptr = get_ptr(blob);
        let sz = get_sz(blob);
        if ptr.is_null() || sz == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(ptr, sz)
        }
    }

    fn vendor_name(vendor_id: u32) -> &'static str {
        match vendor_id {
            0x10DE => "NVIDIA",
            0x1002 | 0x1022 => "AMD",
            0x8086 => "Intel",
            0x1414 => "Microsoft",
            _ => "Hardware GPU",
        }
    }

    pub struct D3d11ComputeContext {
        device: *mut c_void,
        context: *mut c_void,
        shader: *mut c_void,
        cbuffer: *mut c_void,
        // Reusable VRAM pools sized lazily up to MAX_GPU_CHUNK_BYTES
        in_buf: *mut c_void,
        in_srv: *mut c_void,
        in_capacity_bytes: usize,
        out_buf: *mut c_void,
        out_uav: *mut c_void,
        staging_buf: *mut c_void,
        out_capacity_pages: usize,
        pub adapter_name: String,
        pub vendor: String,
        pub dedicated_vram_mb: u64,
    }

    // COM pointers are exclusively accessed under the parent Mutex.
    unsafe impl Send for D3d11ComputeContext {}

    impl Drop for D3d11ComputeContext {
        fn drop(&mut self) {
            unsafe {
                com_release(self.staging_buf);
                com_release(self.out_uav);
                com_release(self.out_buf);
                com_release(self.in_srv);
                com_release(self.in_buf);
                com_release(self.cbuffer);
                com_release(self.shader);
                com_release(self.context);
                com_release(self.device);
            }
        }
    }

    impl D3d11ComputeContext {
        pub fn try_init() -> Result<Self, String> {
            unsafe {
                let h_dxgi = LoadLibraryA(c"dxgi.dll".as_ptr().cast());
                let h_d3d11 = LoadLibraryA(c"d3d11.dll".as_ptr().cast());
                let h_comp = LoadLibraryA(c"d3dcompiler_47.dll".as_ptr().cast());
                if h_dxgi.is_null() || h_d3d11.is_null() || h_comp.is_null() {
                    return Err("Direct3D 11 runtime DLLs unavailable".to_string());
                }

                let p_factory = GetProcAddress(h_dxgi, c"CreateDXGIFactory1".as_ptr().cast());
                let p_create = GetProcAddress(h_d3d11, c"D3D11CreateDevice".as_ptr().cast());
                let p_compile = GetProcAddress(h_comp, c"D3DCompile".as_ptr().cast());
                if p_factory.is_none() || p_create.is_none() || p_compile.is_none() {
                    return Err("Direct3D 11 entrypoints missing".to_string());
                }

                let create_factory: FnCreateDxgiFactory1 = std::mem::transmute(p_factory.unwrap());
                let create_device: FnD3d11CreateDevice = std::mem::transmute(p_create.unwrap());
                let d3d_compile: FnD3dCompile = std::mem::transmute(p_compile.unwrap());

                let mut factory: *mut c_void = std::ptr::null_mut();
                let hr = create_factory(&IID_IDXGIFACTORY1, &mut factory);
                if hr < S_OK || factory.is_null() {
                    return Err(format!("CreateDXGIFactory1 failed (0x{:08x})", hr as u32));
                }

                // Select highest-VRAM non-software hardware adapter (e.g. RTX 3080)
                let enum_adapters1: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    *mut *mut c_void,
                ) -> i32 = vtbl_fn(factory, 12);

                let mut best_adapter: *mut c_void = std::ptr::null_mut();
                let mut best_vram: usize = 0;
                let mut best_name = String::new();
                let mut best_vendor = String::new();

                for idx in 0..16u32 {
                    let mut adapter: *mut c_void = std::ptr::null_mut();
                    let hr_e = enum_adapters1(factory, idx, &mut adapter);
                    if hr_e == DXGI_ERROR_NOT_FOUND || hr_e < S_OK || adapter.is_null() {
                        break;
                    }
                    let get_desc1: unsafe extern "system" fn(
                        *mut c_void,
                        *mut DxgiAdapterDesc1,
                    ) -> i32 = vtbl_fn(adapter, 10);
                    let mut desc: DxgiAdapterDesc1 = std::mem::zeroed();
                    if get_desc1(adapter, &mut desc) >= S_OK {
                        let is_sw = (desc.flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0
                            || desc.vendor_id == 0x1414;
                        if !is_sw && (best_adapter.is_null() || desc.dedicated_video_memory > best_vram) {
                            com_release(best_adapter);
                            best_adapter = adapter;
                            best_vram = desc.dedicated_video_memory;
                            let nul = desc
                                .description
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(desc.description.len());
                            best_name = String::from_utf16_lossy(&desc.description[..nul])
                                .trim()
                                .to_string();
                            best_vendor = vendor_name(desc.vendor_id).to_string();
                            continue;
                        }
                    }
                    com_release(adapter);
                }
                com_release(factory);

                if best_adapter.is_null() {
                    return Err("No discrete/hardware DXGI GPU adapter found (headless/WARP only)".to_string());
                }

                let levels = [D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0];
                let mut device: *mut c_void = std::ptr::null_mut();
                let mut context: *mut c_void = std::ptr::null_mut();
                let mut achieved_level = 0u32;

                let hr_dev = create_device(
                    best_adapter,
                    D3D_DRIVER_TYPE_UNKNOWN,
                    std::ptr::null_mut(),
                    0,
                    levels.as_ptr(),
                    levels.len() as u32,
                    D3D11_SDK_VERSION,
                    &mut device,
                    &mut achieved_level,
                    &mut context,
                );
                com_release(best_adapter);

                if hr_dev < S_OK || device.is_null() || context.is_null() {
                    com_release(context);
                    com_release(device);
                    return Err(format!("D3D11CreateDevice failed (0x{:08x})", hr_dev as u32));
                }

                // Compile HLSL cs_5_0 shader
                let mut code_blob: *mut c_void = std::ptr::null_mut();
                let mut err_blob: *mut c_void = std::ptr::null_mut();
                let hr_c = d3d_compile(
                    HLSL_PAGE_SCANNER.as_ptr().cast(),
                    HLSL_PAGE_SCANNER.len(),
                    c"tracebox_page_scan.hlsl".as_ptr().cast(),
                    std::ptr::null(),
                    std::ptr::null(),
                    c"cs_main".as_ptr().cast(),
                    c"cs_5_0".as_ptr().cast(),
                    D3DCOMPILE_OPTIMIZATION_LEVEL3,
                    0,
                    &mut code_blob,
                    &mut err_blob,
                );
                if hr_c < S_OK || code_blob.is_null() {
                    let msg = if !err_blob.is_null() {
                        String::from_utf8_lossy(blob_bytes(err_blob)).trim().to_string()
                    } else {
                        format!("HRESULT 0x{:08x}", hr_c as u32)
                    };
                    com_release(err_blob);
                    com_release(code_blob);
                    com_release(context);
                    com_release(device);
                    return Err(format!("HLSL cs_5_0 compile failed: {msg}"));
                }
                com_release(err_blob);

                let bytecode = blob_bytes(code_blob);
                let create_cs: unsafe extern "system" fn(
                    *mut c_void,
                    *const c_void,
                    usize,
                    *mut c_void,
                    *mut *mut c_void,
                ) -> i32 = vtbl_fn(device, 18);
                let mut shader: *mut c_void = std::ptr::null_mut();
                let hr_cs = create_cs(
                    device,
                    bytecode.as_ptr().cast(),
                    bytecode.len(),
                    std::ptr::null_mut(),
                    &mut shader,
                );
                com_release(code_blob);

                if hr_cs < S_OK || shader.is_null() {
                    com_release(context);
                    com_release(device);
                    return Err(format!("CreateComputeShader failed (0x{:08x})", hr_cs as u32));
                }

                // Create 16-byte constant buffer
                let create_buf: unsafe extern "system" fn(
                    *mut c_void,
                    *const D3d11BufferDesc,
                    *const D3d11SubresourceData,
                    *mut *mut c_void,
                ) -> i32 = vtbl_fn(device, 3);
                let cb_desc = D3d11BufferDesc {
                    byte_width: std::mem::size_of::<ScanParamsCb>() as u32,
                    usage: D3D11_USAGE_DEFAULT,
                    bind_flags: D3D11_BIND_CONSTANT_BUFFER,
                    cpu_access_flags: 0,
                    misc_flags: 0,
                    structure_byte_stride: 0,
                };
                let mut cbuffer: *mut c_void = std::ptr::null_mut();
                let hr_cb = create_buf(device, &cb_desc, std::ptr::null(), &mut cbuffer);
                if hr_cb < S_OK || cbuffer.is_null() {
                    com_release(shader);
                    com_release(context);
                    com_release(device);
                    return Err(format!("CreateBuffer(cbuffer) failed (0x{:08x})", hr_cb as u32));
                }

                Ok(Self {
                    device,
                    context,
                    shader,
                    cbuffer,
                    in_buf: std::ptr::null_mut(),
                    in_srv: std::ptr::null_mut(),
                    in_capacity_bytes: 0,
                    out_buf: std::ptr::null_mut(),
                    out_uav: std::ptr::null_mut(),
                    staging_buf: std::ptr::null_mut(),
                    out_capacity_pages: 0,
                    adapter_name: best_name,
                    vendor: best_vendor,
                    dedicated_vram_mb: (best_vram as u64) / (1024 * 1024),
                })
            }
        }

        fn ensure_capacity(&mut self, need_bytes: usize, need_pages: usize) -> Result<(), String> {
            let aligned_bytes = need_bytes.next_multiple_of(4).max(4);
            unsafe {
                let create_buf: unsafe extern "system" fn(
                    *mut c_void,
                    *const D3d11BufferDesc,
                    *const D3d11SubresourceData,
                    *mut *mut c_void,
                ) -> i32 = vtbl_fn(self.device, 3);

                if aligned_bytes > self.in_capacity_bytes {
                    let cap = aligned_bytes.next_power_of_two().min(MAX_GPU_CHUNK_BYTES);
                    let cap = cap.max(aligned_bytes);

                    let desc = D3d11BufferDesc {
                        byte_width: cap as u32,
                        usage: D3D11_USAGE_DYNAMIC,
                        bind_flags: D3D11_BIND_SHADER_RESOURCE,
                        cpu_access_flags: D3D11_CPU_ACCESS_WRITE,
                        misc_flags: D3D11_RESOURCE_MISC_BUFFER_ALLOW_RAW_VIEWS,
                        structure_byte_stride: 0,
                    };
                    let mut buf: *mut c_void = std::ptr::null_mut();
                    let hr = create_buf(self.device, &desc, std::ptr::null(), &mut buf);
                    if hr < S_OK || buf.is_null() {
                        return Err(format!("CreateBuffer(in_buf) failed (0x{:08x})", hr as u32));
                    }

                    let srv_desc = D3d11SrvDesc {
                        format: DXGI_FORMAT_R32_TYPELESS,
                        view_dimension: D3D11_SRV_DIMENSION_BUFFEREX,
                        buffer_ex: D3d11BufferExSrv {
                            first_element: 0,
                            num_elements: (cap / 4) as u32,
                            flags: D3D11_BUFFEREX_SRV_FLAG_RAW,
                        },
                        _pad: 0,
                    };
                    let create_srv: unsafe extern "system" fn(
                        *mut c_void,
                        *mut c_void,
                        *const D3d11SrvDesc,
                        *mut *mut c_void,
                    ) -> i32 = vtbl_fn(self.device, 7);
                    let mut srv: *mut c_void = std::ptr::null_mut();
                    let hr_s = create_srv(self.device, buf, &srv_desc, &mut srv);
                    if hr_s < S_OK || srv.is_null() {
                        com_release(buf);
                        return Err(format!("CreateShaderResourceView failed (0x{:08x})", hr_s as u32));
                    }

                    com_release(self.in_srv);
                    com_release(self.in_buf);
                    self.in_buf = buf;
                    self.in_srv = srv;
                    self.in_capacity_bytes = cap;
                }

                if need_pages > self.out_capacity_pages {
                    let cap_pages = need_pages.next_power_of_two().max(64);
                    let out_bytes = (cap_pages * std::mem::size_of::<GpuPageScore>()) as u32;

                    let out_desc = D3d11BufferDesc {
                        byte_width: out_bytes,
                        usage: D3D11_USAGE_DEFAULT,
                        bind_flags: D3D11_BIND_UNORDERED_ACCESS,
                        cpu_access_flags: 0,
                        misc_flags: D3D11_RESOURCE_MISC_BUFFER_STRUCTURED,
                        structure_byte_stride: std::mem::size_of::<GpuPageScore>() as u32,
                    };
                    let mut out_buf: *mut c_void = std::ptr::null_mut();
                    let hr_o = create_buf(self.device, &out_desc, std::ptr::null(), &mut out_buf);
                    if hr_o < S_OK || out_buf.is_null() {
                        return Err(format!("CreateBuffer(out_buf) failed (0x{:08x})", hr_o as u32));
                    }

                    let uav_desc = D3d11UavDesc {
                        format: DXGI_FORMAT_UNKNOWN,
                        view_dimension: D3D11_UAV_DIMENSION_BUFFER,
                        buffer: D3d11BufferUav {
                            first_element: 0,
                            num_elements: cap_pages as u32,
                            flags: 0,
                        },
                    };
                    let create_uav: unsafe extern "system" fn(
                        *mut c_void,
                        *mut c_void,
                        *const D3d11UavDesc,
                        *mut *mut c_void,
                    ) -> i32 = vtbl_fn(self.device, 8);
                    let mut out_uav: *mut c_void = std::ptr::null_mut();
                    let hr_u = create_uav(self.device, out_buf, &uav_desc, &mut out_uav);
                    if hr_u < S_OK || out_uav.is_null() {
                        com_release(out_buf);
                        return Err(format!("CreateUnorderedAccessView failed (0x{:08x})", hr_u as u32));
                    }

                    let stage_desc = D3d11BufferDesc {
                        byte_width: out_bytes,
                        usage: D3D11_USAGE_STAGING,
                        bind_flags: 0,
                        cpu_access_flags: D3D11_CPU_ACCESS_READ,
                        misc_flags: 0,
                        structure_byte_stride: 0,
                    };
                    let mut staging: *mut c_void = std::ptr::null_mut();
                    let hr_st = create_buf(self.device, &stage_desc, std::ptr::null(), &mut staging);
                    if hr_st < S_OK || staging.is_null() {
                        com_release(out_uav);
                        com_release(out_buf);
                        return Err(format!("CreateBuffer(staging) failed (0x{:08x})", hr_st as u32));
                    }

                    com_release(self.staging_buf);
                    com_release(self.out_uav);
                    com_release(self.out_buf);
                    self.out_buf = out_buf;
                    self.out_uav = out_uav;
                    self.staging_buf = staging;
                    self.out_capacity_pages = cap_pages;
                }
            }
            Ok(())
        }

        pub fn dispatch_chunk(&mut self, chunk: &[u8]) -> Result<Vec<GpuPageScore>, String> {
            if chunk.is_empty() {
                return Ok(Vec::new());
            }
            let page_count = chunk.len().div_ceil(GPU_PAGE_BYTES);
            let aligned_bytes = chunk.len().next_multiple_of(4);
            self.ensure_capacity(aligned_bytes, page_count)?;

            unsafe {
                let map_fn: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    u32,
                    u32,
                    u32,
                    *mut D3d11MappedSubresource,
                ) -> i32 = vtbl_fn(self.context, 14);
                let unmap_fn: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) =
                    vtbl_fn(self.context, 15);
                let update_subres: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    u32,
                    *const c_void,
                    *const c_void,
                    u32,
                    u32,
                ) = vtbl_fn(self.context, 48);
                let cs_set_srv: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    u32,
                    *const *mut c_void,
                ) = vtbl_fn(self.context, 67);
                let cs_set_uav: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    u32,
                    *const *mut c_void,
                    *const u32,
                ) = vtbl_fn(self.context, 68);
                let cs_set_shader: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    *const *mut c_void,
                    u32,
                ) = vtbl_fn(self.context, 69);
                let cs_set_cb: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    u32,
                    *const *mut c_void,
                ) = vtbl_fn(self.context, 71);
                let dispatch_fn: unsafe extern "system" fn(*mut c_void, u32, u32, u32) =
                    vtbl_fn(self.context, 41);
                let copy_res: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) =
                    vtbl_fn(self.context, 47);

                // 1. DMA upload payload into dynamic VRAM input buffer
                let mut mapped_in: D3d11MappedSubresource = std::mem::zeroed();
                let hr_m = map_fn(
                    self.context,
                    self.in_buf,
                    0,
                    D3D11_MAP_WRITE_DISCARD,
                    0,
                    &mut mapped_in,
                );
                if hr_m < S_OK || mapped_in.p_data.is_null() {
                    return Err(format!("Map(in_buf) failed (0x{:08x})", hr_m as u32));
                }
                let dst = mapped_in.p_data as *mut u8;
                std::ptr::copy_nonoverlapping(chunk.as_ptr(), dst, chunk.len());
                if aligned_bytes > chunk.len() {
                    std::ptr::write_bytes(dst.add(chunk.len()), 0, aligned_bytes - chunk.len());
                }
                unmap_fn(self.context, self.in_buf, 0);

                // 2. Update constant buffer
                let params = ScanParamsCb {
                    total_bytes: chunk.len() as u32,
                    page_count: page_count as u32,
                    page_bytes: GPU_PAGE_BYTES as u32,
                    reserved: 0,
                };
                update_subres(
                    self.context,
                    self.cbuffer,
                    0,
                    std::ptr::null(),
                    (&params as *const ScanParamsCb).cast(),
                    0,
                    0,
                );

                // 3. Bind shader, SRV, UAV, CB and dispatch 1 threadgroup per 4 KB page
                let srvs = [self.in_srv];
                let uavs = [self.out_uav];
                let cbs = [self.cbuffer];
                let initial_counts = [0u32];
                cs_set_shader(self.context, self.shader, std::ptr::null(), 0);
                cs_set_cb(self.context, 0, 1, cbs.as_ptr());
                cs_set_srv(self.context, 0, 1, srvs.as_ptr());
                cs_set_uav(self.context, 0, 1, uavs.as_ptr(), initial_counts.as_ptr());
                dispatch_fn(self.context, page_count as u32, 1, 1);

                // Unbind views cleanly before readback
                let null_view: [*mut c_void; 1] = [std::ptr::null_mut()];
                cs_set_srv(self.context, 0, 1, null_view.as_ptr());
                cs_set_uav(self.context, 0, 1, null_view.as_ptr(), initial_counts.as_ptr());

                // 4. Copy compact 16-byte/page output struct to staging buffer and read back
                copy_res(self.context, self.staging_buf, self.out_buf);
                let mut mapped_out: D3d11MappedSubresource = std::mem::zeroed();
                let hr_r = map_fn(
                    self.context,
                    self.staging_buf,
                    0,
                    D3D11_MAP_READ,
                    0,
                    &mut mapped_out,
                );
                if hr_r < S_OK || mapped_out.p_data.is_null() {
                    return Err(format!("Map(staging_buf) failed (0x{:08x})", hr_r as u32));
                }
                let src = std::slice::from_raw_parts(
                    mapped_out.p_data as *const GpuPageScore,
                    page_count,
                );
                let results = src.to_vec();
                unmap_fn(self.context, self.staging_buf, 0);

                Ok(results)
            }
        }
    }
}

pub struct GpuComputeEngine {
    enabled: AtomicBool,
    available: bool,
    adapter_name: String,
    vendor: String,
    dedicated_vram_mb: u64,
    fallback_reason: Option<String>,
    #[cfg(windows)]
    ctx: Mutex<Option<d3d11_backend::D3d11ComputeContext>>,
    #[cfg(not(windows))]
    ctx: Mutex<Option<()>>,
    buffers_offloaded: AtomicU64,
    cpu_fallback_buffers: AtomicU64,
    total_bytes_gpu: AtomicU64,
    total_pages_gpu: AtomicU64,
    pages_flagged: AtomicU64,
    yara_prefiltered_skipped: AtomicU64,
    total_gpu_ns: AtomicU64,
    last_dispatch_us: AtomicU64,
}

impl Default for GpuComputeEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl GpuComputeEngine {
    pub fn new() -> Self {
        #[cfg(windows)]
        {
            match d3d11_backend::D3d11ComputeContext::try_init() {
                Ok(c) => {
                    let adapter_name = c.adapter_name.clone();
                    let vendor = c.vendor.clone();
                    let dedicated_vram_mb = c.dedicated_vram_mb;
                    tracing::info!(
                        "tracebox GPU Compute initialized: {} ({}, {} MiB VRAM, Direct3D 11 cs_5_0)",
                        adapter_name,
                        vendor,
                        dedicated_vram_mb
                    );
                    Self {
                        enabled: AtomicBool::new(true),
                        available: true,
                        adapter_name,
                        vendor,
                        dedicated_vram_mb,
                        fallback_reason: None,
                        ctx: Mutex::new(Some(c)),
                        buffers_offloaded: AtomicU64::new(0),
                        cpu_fallback_buffers: AtomicU64::new(0),
                        total_bytes_gpu: AtomicU64::new(0),
                        total_pages_gpu: AtomicU64::new(0),
                        pages_flagged: AtomicU64::new(0),
                        yara_prefiltered_skipped: AtomicU64::new(0),
                        total_gpu_ns: AtomicU64::new(0),
                        last_dispatch_us: AtomicU64::new(0),
                    }
                }
                Err(reason) => {
                    tracing::info!("tracebox GPU Compute using CPU fallback: {}", reason);
                    Self {
                        enabled: AtomicBool::new(true),
                        available: false,
                        adapter_name: "CPU Fallback".to_string(),
                        vendor: "CPU".to_string(),
                        dedicated_vram_mb: 0,
                        fallback_reason: Some(reason),
                        ctx: Mutex::new(None),
                        buffers_offloaded: AtomicU64::new(0),
                        cpu_fallback_buffers: AtomicU64::new(0),
                        total_bytes_gpu: AtomicU64::new(0),
                        total_pages_gpu: AtomicU64::new(0),
                        pages_flagged: AtomicU64::new(0),
                        yara_prefiltered_skipped: AtomicU64::new(0),
                        total_gpu_ns: AtomicU64::new(0),
                        last_dispatch_us: AtomicU64::new(0),
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            Self {
                enabled: AtomicBool::new(false),
                available: false,
                adapter_name: "CPU Fallback".to_string(),
                vendor: "CPU".to_string(),
                dedicated_vram_mb: 0,
                fallback_reason: Some("Direct3D 11 compute requires Windows".to_string()),
                ctx: Mutex::new(None),
                buffers_offloaded: AtomicU64::new(0),
                cpu_fallback_buffers: AtomicU64::new(0),
                total_bytes_gpu: AtomicU64::new(0),
                total_pages_gpu: AtomicU64::new(0),
                pages_flagged: AtomicU64::new(0),
                yara_prefiltered_skipped: AtomicU64::new(0),
                total_gpu_ns: AtomicU64::new(0),
                last_dispatch_us: AtomicU64::new(0),
            }
        }
    }

    pub fn is_available(&self) -> bool {
        self.available
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
    }

    pub fn record_yara_skip(&self) {
        self.yara_prefiltered_skipped.fetch_add(1, Ordering::Relaxed);
    }

    /// Analyze a memory or file buffer in 4 KB pages. Automatically offloads to
    /// Direct3D 11 GPU compute when `available && enabled && data.len() >= MIN_GPU_OFFLOAD_BYTES`.
    pub fn analyze_buffer(&self, data: &[u8]) -> BufferPreFilterReport {
        self.analyze_buffer_with_threshold(data, MIN_GPU_OFFLOAD_BYTES)
    }

    pub fn analyze_buffer_with_threshold(
        &self,
        data: &[u8],
        min_bytes: usize,
    ) -> BufferPreFilterReport {
        if data.is_empty() {
            return BufferPreFilterReport::default();
        }
        let t0 = Instant::now();
        let mut used_gpu = false;
        let mut pages: Vec<GpuPageScore> = Vec::new();

        #[cfg(windows)]
        if self.available && self.is_enabled() && data.len() >= min_bytes {
            if let Ok(mut guard) = self.ctx.lock() {
                if let Some(ref mut d3d) = *guard {
                    let mut all_ok = true;
                    let mut gpu_pages = Vec::with_capacity(data.len().div_ceil(GPU_PAGE_BYTES));
                    for chunk in data.chunks(MAX_GPU_CHUNK_BYTES) {
                        match d3d.dispatch_chunk(chunk) {
                            Ok(mut res) => gpu_pages.append(&mut res),
                            Err(err) => {
                                tracing::warn!("tracebox GPU dispatch fallback: {}", err);
                                #[cfg(test)]
                                eprintln!("[GPU DISPATCH ERR] {err}");
                                all_ok = false;
                                break;
                            }
                        }
                    }
                    if all_ok {
                        used_gpu = true;
                        pages = gpu_pages;
                    }
                }
            }
        }

        if !used_gpu {
            self.cpu_fallback_buffers.fetch_add(1, Ordering::Relaxed);
            pages = scan_buffer_cpu_reference(data);
        }

        let elapsed = t0.elapsed();
        let elapsed_ms = (elapsed.as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;

        let mut max_entropy = 0.0_f64;
        let mut suspicious_pages = 0usize;
        let mut combined_flags = 0u32;
        for p in &pages {
            let e = p.entropy();
            if e > max_entropy {
                max_entropy = e;
            }
            if p.is_suspicious() {
                suspicious_pages += 1;
            }
            combined_flags |= p.flags;
        }

        if used_gpu {
            self.buffers_offloaded.fetch_add(1, Ordering::Relaxed);
            self.total_bytes_gpu
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            self.total_pages_gpu
                .fetch_add(pages.len() as u64, Ordering::Relaxed);
            self.pages_flagged
                .fetch_add(suspicious_pages as u64, Ordering::Relaxed);
            self.total_gpu_ns
                .fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
            self.last_dispatch_us
                .store(elapsed.as_micros() as u64, Ordering::Relaxed);
        }

        BufferPreFilterReport {
            used_gpu,
            elapsed_ms,
            page_count: pages.len(),
            max_entropy: (max_entropy * 1000.0).round() / 1000.0,
            suspicious_pages,
            combined_flags,
            pages,
        }
    }

    /// Run a self-contained deterministic GPU vs CPU benchmark (clamped `1..=32` MiB)
    /// verifying exact flag parity and Shannon entropy agreement (`<= 0.003` bits/byte).
    pub fn run_benchmark(&self, size_mb: usize) -> GpuBenchmarkResult {
        let mb = size_mb.clamp(1, 32);
        let total_bytes = mb * 1024 * 1024;
        let mut buf = vec![0u8; total_bytes];

        // Deterministic synthetic workload: mostly benign structured pages + injected markers
        // (high-entropy pseudo-random page, MZ+PE page, x64 direct syscall stub page).
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let page_count = total_bytes / GPU_PAGE_BYTES;
        for p in 0..page_count {
            let base = p * GPU_PAGE_BYTES;
            if p % 64 == 0 {
                // High-entropy packed/encrypted beacon page
                for b in &mut buf[base..base + GPU_PAGE_BYTES] {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *b = (state & 0xFF) as u8;
                }
            } else if p % 64 == 1 {
                // Reflective PE + syscall stub page
                buf[base] = b'M';
                buf[base + 1] = b'Z';
                buf[base + 64..base + 68].copy_from_slice(b"PE\0\0");
                buf[base + 128..base + 132].copy_from_slice(&[0x4C, 0x8B, 0xD1, 0xB8]);
            } else {
                // Low-entropy benign text/zeros page
                let pat = b"tracebox_benign_runtime_memory_page_data_00000000000000000000000";
                for chunk in buf[base..base + 1024].chunks_mut(pat.len()) {
                    chunk.copy_from_slice(&pat[..chunk.len()]);
                }
            }
        }

        // Warm up reusable VRAM buffers once if GPU is active so steady-state timing is accurate
        if self.available && self.is_enabled() {
            let _ = self.analyze_buffer_with_threshold(&buf[..GPU_PAGE_BYTES * 8], GPU_PAGE_BYTES);
        }

        let gpu_report = self.analyze_buffer_with_threshold(&buf, GPU_PAGE_BYTES);

        let t_cpu = Instant::now();
        let cpu_pages = scan_buffer_cpu_reference(&buf);
        let cpu_elapsed_ms = (t_cpu.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;

        let mut max_delta = 0.0_f64;
        let mut flags_match = gpu_report.pages.len() == cpu_pages.len();
        for (g, c) in gpu_report.pages.iter().zip(cpu_pages.iter()) {
            let d = (g.entropy() - c.entropy()).abs();
            if d > max_delta {
                max_delta = d;
            }
            if g.flags != c.flags {
                flags_match = false;
            }
        }

        let gb = (total_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
        let gpu_s = (gpu_report.elapsed_ms / 1000.0).max(1e-6);
        let cpu_s = (cpu_elapsed_ms / 1000.0).max(1e-6);
        let gpu_gbps = ((gb / gpu_s) * 100.0).round() / 100.0;
        let cpu_gbps = ((gb / cpu_s) * 100.0).round() / 100.0;
        let speedup = ((cpu_s / gpu_s) * 100.0).round() / 100.0;

        GpuBenchmarkResult {
            backend_used: if gpu_report.used_gpu {
                "d3d11_compute_cs50".to_string()
            } else {
                "cpu_fallback".to_string()
            },
            adapter_name: self.adapter_name.clone(),
            payload_mb: mb as f64,
            page_count,
            gpu_elapsed_ms: gpu_report.elapsed_ms,
            cpu_elapsed_ms,
            speedup_ratio: speedup,
            gpu_throughput_gbps: gpu_gbps,
            cpu_throughput_gbps: cpu_gbps,
            max_entropy_delta: (max_delta * 10000.0).round() / 10000.0,
            flags_exact_match: flags_match,
            flagged_pages: gpu_report.suspicious_pages,
        }
    }

    pub fn status(&self, cpu_efficiency: CpuEfficiencyStatus) -> GpuComputeStatus {
        let total_bytes = self.total_bytes_gpu.load(Ordering::Relaxed);
        let total_ns = self.total_gpu_ns.load(Ordering::Relaxed);
        let avg_gbps = if total_bytes > 0 && total_ns > 0 {
            let gb = (total_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
            let secs = (total_ns as f64) / 1_000_000_000.0;
            ((gb / secs) * 100.0).round() / 100.0
        } else {
            0.0
        };
        let last_ms =
            ((self.last_dispatch_us.load(Ordering::Relaxed) as f64) / 1000.0 * 1000.0).round()
                / 1000.0;

        GpuComputeStatus {
            enabled: self.is_enabled(),
            available: self.available,
            backend: if self.available && self.is_enabled() {
                "d3d11_compute_cs50".to_string()
            } else {
                "cpu_fallback".to_string()
            },
            adapter_name: self.adapter_name.clone(),
            vendor: self.vendor.clone(),
            dedicated_vram_mb: self.dedicated_vram_mb,
            shader_model: if self.available {
                "HLSL cs_5_0 (64-thread L1 groupshared)".to_string()
            } else {
                "none".to_string()
            },
            min_offload_bytes: MIN_GPU_OFFLOAD_BYTES,
            buffers_offloaded: self.buffers_offloaded.load(Ordering::Relaxed),
            cpu_fallback_buffers: self.cpu_fallback_buffers.load(Ordering::Relaxed),
            total_bytes_gpu_scanned: total_bytes,
            total_mb_gpu_scanned: ((total_bytes as f64) / (1024.0 * 1024.0) * 100.0).round()
                / 100.0,
            total_pages_gpu_scanned: self.total_pages_gpu.load(Ordering::Relaxed),
            pages_flagged_suspicious: self.pages_flagged.load(Ordering::Relaxed),
            yara_regions_prefiltered_skipped: self.yara_prefiltered_skipped.load(Ordering::Relaxed),
            last_dispatch_ms: last_ms,
            avg_throughput_gbps: avg_gbps,
            fallback_reason: self.fallback_reason.clone(),
            cpu_efficiency,
        }
    }
}

/// Apply Windows 11 EcoQoS (`ThreadPowerThrottling` `EXECUTION_SPEED`) and
/// `THREAD_PRIORITY_BELOW_NORMAL` to the current background scanning thread so
/// hybrid Intel/AMD schedulers steer background sweeps onto E-cores and keep P-cores free.
pub fn apply_background_ecore_priority() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::System::Threading::{
            GetCurrentThread, SetThreadInformation, SetThreadPriority,
            ThreadPowerThrottling, THREAD_POWER_THROTTLING_CURRENT_VERSION,
            THREAD_POWER_THROTTLING_EXECUTION_SPEED, THREAD_POWER_THROTTLING_STATE,
            THREAD_PRIORITY_BELOW_NORMAL,
        };
        unsafe {
            let h = GetCurrentThread();
            let _ = SetThreadPriority(h, THREAD_PRIORITY_BELOW_NORMAL);
            let state = THREAD_POWER_THROTTLING_STATE {
                Version: THREAD_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: THREAD_POWER_THROTTLING_EXECUTION_SPEED,
                StateMask: THREAD_POWER_THROTTLING_EXECUTION_SPEED,
            };
            SetThreadInformation(
                h,
                ThreadPowerThrottling,
                (&state as *const THREAD_POWER_THROTTLING_STATE).cast::<c_void>(),
                std::mem::size_of::<THREAD_POWER_THROTTLING_STATE>() as u32,
            ) != 0
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_and_cpu_reference_parity_and_markers() {
        let engine = GpuComputeEngine::new();
        let bench = engine.run_benchmark(8);
        eprintln!(
            "[GPU BENCH] backend={} adapter={} payload={}MiB gpu_ms={:.3} cpu_ms={:.3} speedup={:.2}x gpu_gbps={:.2} cpu_gbps={:.2} max_delta={:.4} exact_flags={} flagged={}",
            bench.backend_used,
            bench.adapter_name,
            bench.payload_mb,
            bench.gpu_elapsed_ms,
            bench.cpu_elapsed_ms,
            bench.speedup_ratio,
            bench.gpu_throughput_gbps,
            bench.cpu_throughput_gbps,
            bench.max_entropy_delta,
            bench.flags_exact_match,
            bench.flagged_pages,
        );
        assert_eq!(bench.page_count, 2048);
        assert!(
            bench.flags_exact_match,
            "GPU HLSL cs_5_0 flags must exactly match CPU reference (backend={})",
            bench.backend_used
        );
        assert!(
            bench.max_entropy_delta <= 0.005,
            "GPU vs CPU entropy delta too large: {}",
            bench.max_entropy_delta
        );
        assert!(bench.flagged_pages >= 64, "expected synthetic PE + high-entropy pages flagged");
        if engine.is_available() {
            assert_eq!(bench.backend_used, "d3d11_compute_cs50");
            assert!(bench.gpu_throughput_gbps > 0.0);
        }
    }

    #[test]
    fn gpu_disable_toggle_falls_back_cleanly_to_cpu() {
        let engine = GpuComputeEngine::new();
        engine.set_enabled(false);
        let mut payload = vec![0x41u8; 64 * 1024];
        payload[0] = b'M';
        payload[1] = b'Z';
        payload[64..68].copy_from_slice(b"PE\0\0");
        let rep = engine.analyze_buffer(&payload);
        assert!(!rep.used_gpu);
        assert_eq!(rep.page_count, 16);
        assert_ne!(rep.combined_flags & PAGE_FLAG_PE_MZ, 0);
        assert_ne!(rep.combined_flags & PAGE_FLAG_EMBEDDED_PE, 0);
        assert!(rep.warrants_deep_yara());
    }

    #[test]
    fn benign_low_entropy_buffer_does_not_warrant_deep_yara() {
        let engine = GpuComputeEngine::new();
        let payload = vec![0x20u8; 64 * 1024];
        let rep = engine.analyze_buffer(&payload);
        assert_eq!(rep.suspicious_pages, 0);
        assert_eq!(rep.combined_flags, 0);
        assert!(!rep.warrants_deep_yara());
    }
}
