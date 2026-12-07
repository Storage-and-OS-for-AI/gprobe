# gprobe Attach System

The attach system in gprobe provides a modular framework for attaching eBPF programs to various event sources in userspace. It supports multiple attachment types including function probes (uprobes), syscall tracing, and specialized GPU kernel instrumentation for NVIDIA CUDA, AMD ROCm/HIP and MetaX MACA.

## Architecture Overview

### Core Design Principles

1. **Modular Design**: Each attach type is implemented as a separate module inheriting from `base_attach_impl`
2. **Unified Interface**: All attach implementations follow the same interface pattern for consistency
3. **Extensibility**: New attach types can be easily added by implementing the base interface
4. **Cross-Process Support**: Attach points can be shared across processes using shared memory

### Component Structure

```
attach/
├── base_attach_impl/           # Base interface and common functionality
├── frida_uprobe_attach_impl/   # Function instrumentation using Frida
├── syscall_trace_attach_impl/  # System call tracing
├── nv_attach_impl/             # NVIDIA CUDA kernel instrumentation (PTX injection)
├── rocm_attach_impl/           # AMD ROCm/HIP kernel instrumentation (LLVM IR)
├── maca_attach_impl/           # MetaX MACA kernel instrumentation (LLVM IR)
├── simple_attach_impl/         # Simplified attach wrapper
└── text_segment_transformer/   # Binary rewriting for syscall interception
```

## Base Interface

The `base_attach_impl` class defines the core interface that all attach implementations must follow:

```cpp
class base_attach_impl {
public:
    // Detach an attachment by ID
    virtual int detach_by_id(int id) = 0;
    
    // Create attachment with eBPF callback
    virtual int create_attach_with_ebpf_callback(
        ebpf_run_callback &&cb, 
        const attach_private_data &private_data,
        int attach_type) = 0;
    
    // Register custom helper functions
    virtual void register_custom_helpers(
        ebpf_helper_register_callback register_callback);
    
    // Call attach-specific functionality
    virtual void *call_attach_specific_function(
        const std::string &name, void *data);
};
```

### Key Types

- **`ebpf_run_callback`**: Function that executes eBPF program with prepared context
- **`attach_private_data`**: Base class for attach-specific configuration data
- **`override_return_set_callback`**: Thread-local callback for modifying return values

## Attach Implementations

### 1. Frida Uprobe Attach (`frida_uprobe_attach_impl`)

Provides dynamic function instrumentation using Frida-gum framework.

**Features:**
- Function entry probes (uprobe)
- Function return probes (uretprobe)
- Override probes (modify function behavior)
- Function replacement (ureplace)

**Attach Types:**
- `ATTACH_UPROBE` (6): Execute at function entry
- `ATTACH_URETPROBE` (7): Execute at function return
- `ATTACH_UPROBE_OVERRIDE` (1008): Override function behavior
- `ATTACH_UREPLACE` (1009): Replace function entirely

**Key Components:**
- Register state capture via `pt_regs`
- Multiple callback types for different probe scenarios
- Thread-local CPU context management

### 2. Syscall Trace Attach (`syscall_trace_attach_impl`)

Intercepts and traces system calls without kernel support.

**Features:**
- Trace syscall entry and exit
- Per-syscall or global callbacks
- Minimal performance overhead

**Key Components:**
- `trace_event_raw_sys_enter/exit`: eBPF-compatible event structures
- Syscall dispatcher with up to 512 syscall slots
- Integration with text segment transformer for interception

**Workflow:**
1. Text segment transformer hooks syscall instructions
2. Hooks redirect to `dispatch_syscall`
3. Dispatcher calls registered eBPF programs
4. Original syscall executed if not overridden

### 3. CUDA Attach (`nv_attach_impl`)

Instruments CUDA kernels and GPU operations (Linux only).

**Features:**
- Memory operation capture
- Kernel function probes/retprobes
- PTX code transformation
- eBPF-to-PTX compilation

**Attach Types:**
- `ATTACH_CUDA_PROBE` (8): CUDA kernel entry
- `ATTACH_CUDA_RETPROBE` (9): CUDA kernel exit

**Implementation:**
1. Intercepts CUDA runtime APIs
2. Extracts and modifies PTX code
3. Injects eBPF programs as PTX
4. Recompiles and loads modified kernels

### 4. ROCm/HIP Attach (`rocm_attach_impl`)

Instruments AMD HIP kernels at the **LLVM IR** level (Linux only). Unlike the
CUDA backend, which patches PTX taken from an already-compiled fat binary, this
backend recompiles the kernel's device code with the probe linked in.

**Features:**
- Kernel function probes/retprobes (`kprobe` / `kretprobe`)
- eBPF-to-LLVM-IR compilation for the `amdgcn-amd-amdhsa` target
- Device-side helper trampoline (`trampoline/default_trampoline.hip`)
- CPU/GPU shared maps using `hipHostRegister`

**Attach Types:**
- `ATTACH_ROCM_PROBE` (8): HIP kernel entry
- `ATTACH_ROCM_RETPROBE` (9): HIP kernel exit

**Runtime API interception** (Frida-gum):

| Function | Purpose |
|----------|---------|
| `hipLaunchKernel` | Redirect the launch to the instrumented kernel |
| `__hipRegisterFunction` | Map host stub → device kernel name |
| `__hipRegisterVar` | Mirror device globals into the instrumented module |
| `hipModuleLaunchKernel` / `hipModuleGetFunction` | Driver-API launch path |
| `hipMemcpyToSymbol[Async]` / `hipMemcpyFromSymbol[Async]` | Keep symbol reads/writes visible |
| `hipGraphAddKernelNode`, `hipGraph*KernelNodeSetParams` | CUDA-Graph-style captured launches |

**Pipeline:**

1. eBPF bytecode → LLVM IR for `amdgcn-amd-amdhsa` (GPU mode: eBPF stack in
   `addrspace(5)`, flat context via `addrspacecast 5 → 0`). Each probe type gets
   its own IR module, with entry symbols `ebpf_probe_entry_<kernel>` and
   `ebpf_probe_return_<kernel>`.
2. The IR is written to a temporary file and the agent `fork`+`exec`s
   `hip-pipeline-helper` with `--hip <kernel source> --ir <probe.ll>
   --helper <trampoline.hip> --kernel <name> --mcpu <gfx arch> --output <hsaco>`.
3. The helper compiles the kernel source to device IR
   (`hipcc --offload-device-only -emit-llvm`), links the probe module, inserts
   the probe calls, and emits an `.hsaco` (`amdclang -O3` + `lld`). Running the
   step in a separate process isolates the ROCm LLVM version from the agent's.
4. The agent loads the result with `hipModuleLoadData`, copies `constData` and
   `map_info` into device global memory, resolves the instrumented
   `hipFunction_t`, and redirects subsequent launches to
   `hipModuleLaunchKernel`.

A single instrumented image can host both the kprobe and the kretprobe of the
same kernel. Re-instrumenting swaps the entry first, drains in-flight launches
via `hipEvent` (2 s timeout), and only then unloads the previous module.

**Requirements and environment:**
- The kernel source file must be available at runtime:
  `GPROBE_ROCM_HIP_SOURCE=/path/to/kernel.hip` (**required**).
- `GPROBE_ROCM_MCPU` (default `gfx1100`) selects the target GPU.
- `GPROBE_ROCM_HELPER_PATH` overrides the trampoline path;
  `GPROBE_HIP_PIPELINE_HELPER` overrides the pipeline helper binary.
- Build with `-DGPROBE_LLVM_JIT=1 -DGPROBE_ENABLE_ROCM_ATTACH=ON
  -DGPROBE_ROCM_ROOT=/opt/rocm -DBUILD_LLVM_HIP_CLI=ON
  -DGPROBE_ENABLE_FRIDA=ON`.
- Probe programs are routed by the `rocm__` name prefix.

### 5. MetaX MACA Attach (`maca_attach_impl`)

Instruments MetaX (沐曦) MACA kernels at the **LLVM IR** level (Linux only). It
is a port of the ROCm backend: same pipeline shape, same probe model, with the
driver API replaced by `mcModule*` / `mcLaunchKernel` and the device triple
replaced by `mxc-metax-macahca`.

**Features:**
- Kernel function probes/retprobes (`kprobe` / `kretprobe`)
- eBPF-to-LLVM-IR compilation for the `mxc-metax-macahca` target
- Device-side helper trampoline (`trampoline/default_trampoline.maca`)
- CPU/GPU shared maps using `mcHostRegister`

**Attach Types:**
- `ATTACH_MACA_PROBE` (8): MACA kernel entry
- `ATTACH_MACA_RETPROBE` (9): MACA kernel exit

**Runtime API interception** (Frida-gum):

| Function | Purpose |
|----------|---------|
| `mcLaunchKernel` | Redirect the launch to the instrumented kernel |
| `__mcRegisterFunction` | Map host stub → device kernel name |
| `__mcRegisterVar` | Mirror device globals |
| `mcModuleLaunchKernel` / `mcModuleGetFunction` | Driver-API launch path |
| `mcMemcpyToSymbol[Async]` / `mcMemcpyFromSymbol[Async]` | Keep symbol reads/writes visible |
| `mcGraphAddKernelNode`, `mcGraph*KernelNodeSetParams` | Captured/graph launches |

**Pipeline:**

1. eBPF bytecode → LLVM IR for `mxc-metax-macahca`, one module per probe.
2. The agent `fork`+`exec`s `maca-pipeline-helper` with the same argument shape
   as the HIP helper (`--maca <source> --ir ... --helper <trampoline.maca>
   --kernel <name> --mcpu <arch> --output <object>`).
3. The helper is **LLVM-free**: MetaX ships no development libraries and its
   toolchain is LLVM 12, so `maca_ir_converter` first rewrites the
   opaque-pointer eBPF IR into typed-pointer text; the kernel is lowered to IR
   with `mxcc -maca-device-only -S -emit-llvm`, modules are merged with
   `llvm-link`, probes are inserted by a textual IR pass, and the device object
   is produced with `mxcc -x ir -input-is-device -device-obj` (ELF machine
   `0xfd`).
4. Before loading, the agent scans the ELF symbol table for `SHN_UNDEF`
   entries: `mxcc` does not diagnose a missing `_bpf_helper_ext_<id>`, and
   `mcModuleLoadData` would otherwise fail with a bare `mcErrorInvalidValue`.
   The object is then loaded with `mcModuleLoadData`, `constData` / `map_info`
   are copied with `mcMemcpyHtoD`, and launches are redirected to
   `mcModuleLaunchKernel`.

**Platform notes:**
- Wavefront size is 64 on `xcore1000`; the trampoline serializes helper calls
  over `warpSize` lanes and treats `__activemask()` as a 64-bit mask.
- The Tegra-only host-mapped map types (1512/1513) are not provided.
- `sm_id` / `warp_id` are approximated (`blockIdx.x`, `threadIdx.x / warpSize`);
  only the CUDA backend reads the physical `%smid` / `%warpid` registers.

**Requirements and environment:**
- `GPROBE_MACA_SOURCE=/path/to/kernel.maca` (**required**).
- `GPROBE_MACA_MCPU` (default `xcore1000`).
- `GPROBE_MACA_HELPER_PATH`, `GPROBE_MACA_PIPELINE_HELPER` override the
  trampoline and pipeline helper paths.
- Build with `-DGPROBE_LLVM_JIT=1 -DGPROBE_ENABLE_MACA_ATTACH=ON
  -DGPROBE_MACA_ROOT=/opt/maca -DBUILD_LLVM_MACA_CLI=ON
  -DGPROBE_ENABLE_FRIDA=ON`.
- Probe programs are routed by the `maca__` name prefix.

### 6. GPU Backends at a Glance

| Aspect | NVIDIA (`nv`) | AMD ROCm (`rocm`) | MetaX MACA (`maca`) |
|--------|---------------|-------------------|---------------------|
| Instrumentation layer | PTX text | LLVM IR | LLVM IR |
| Device code source | `cuobjdump --extract-ptx` from the fat binary | kernel source, recompiled | kernel source, recompiled |
| Probe IR target | `ptx` (`sm_XX`, auto-detected) | `amdgcn-amd-amdhsa` | `mxc-metax-macahca` |
| Insertion stage | external PTX pass `.so` (JSON protocol) | `hip-pipeline-helper` (fork+exec) | `maca-pipeline-helper` (fork+exec) |
| Device image | `.cubin` via `nvPTXCompiler` | `.hsaco` via `amdclang` + `lld` | ELF (`machine 0xfd`) via `mxcc` |
| Load API | `cuModuleLoadDataEx` | `hipModuleLoadData` | `mcModuleLoadData` |
| Launch replacement | `cudaLaunchKernel` / `cuLaunchKernel` / graph nodes | `hipLaunchKernel` → `hipModuleLaunchKernel` | `mcLaunchKernel` → `mcModuleLaunchKernel` |
| Source file required | no | yes (`GPROBE_ROCM_HIP_SOURCE`) | yes (`GPROBE_MACA_SOURCE`) |
| `sm_id` / `warp_id` | hardware `%smid` / `%warpid` | approximated | approximated |
| Probe name prefix | `cuda__` | `rocm__` | `maca__` |

**Device-side helpers.** All three backends expose the same GPU helper IDs
(501 `ebpf_puts`, 502 globaltimer, 503/504/505 blockIdx/blockDim/threadIdx,
506 membar, 508 gridDim, 509 SM id, 510 warp id, 511 lane id). The eBPF call
`CALL imm=<id>` is lowered to a call to `_bpf_helper_ext_<id>`, whose body is
provided by the backend's trampoline. That is why the GPU backends leave
`register_custom_helpers()` empty: the helpers are device functions, not host
function pointers. Map helpers take a fast path for GPU map types (direct UVA
address arithmetic); everything else goes through the `constData` →
`CommSharedMem` request/response protocol, serviced by a host watcher thread.

### 7. Simple Attach (`simple_attach_impl`)

Wrapper providing simplified attach interface for custom event sources.

**Features:**
- Single callback model
- String-based configuration
- Easy integration for new event types

**Use Case:**
Ideal for prototyping new attach types or simple event sources that don't require complex context preparation.

## Private Data System

Each attach type defines its own `attach_private_data` subclass:

```cpp
struct attach_private_data {
    virtual int initialize_from_string(const std::string_view &sv);
    virtual std::string to_string() const;
};
```

Examples:
- `frida_attach_private_data`: Function address, offset, module info
- `syscall_trace_private_data`: Syscall number, entry/exit flag
- `nv_attach_private_data`: Kernel name, attach type

## Helper Functions

Attach implementations can register custom helper functions:

```cpp
// Global helpers available to all attach types
gprobe_set_retval()      // Set function return value
gprobe_override_return()  // Override with specific value

// Attach-specific helpers registered via register_custom_helpers()
```

## Thread Safety

- Each attach implementation manages its own synchronization
- Thread-local storage for per-thread state (e.g., override callbacks)
- Shared memory operations are atomic where necessary

## Adding New Attach Types

1. Create new directory under `attach/`
2. Inherit from `base_attach_impl`
3. Implement required virtual methods
4. Define custom `attach_private_data` if needed
5. Add to `CMakeLists.txt`
6. Register attach type IDs in runtime

## Platform Support

- **Linux**: All attach types supported
- **macOS**: Limited to Frida-based attachments
- **Windows**: Not currently supported

Special requirements:
- CUDA attach requires NVIDIA GPU and CUDA toolkit
- Syscall trace requires text segment modification permissions
- Some features may require root/elevated privileges

## Performance Considerations

1. **Frida Uprobe**: ~10-100ns overhead per probe
2. **Syscall Trace**: Minimal overhead for untraced syscalls
3. **CUDA Attach**: Overhead varies with kernel complexity
4. **Simple Attach**: Depends on callback implementation

## Integration with Runtime

The attach system integrates with the gprobe runtime through:
- Handler manager for object lifecycle
- Shared memory for cross-process access
- VM interface for eBPF program execution
- Helper function registration system