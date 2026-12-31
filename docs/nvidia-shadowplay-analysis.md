# NVIDIA App 11.0.9.603 recording forensics (ShadowPlay)

Scope: static inspection of the supplied installer and the local Windows/NVIDIA
driver state. No NVIDIA binaries were patched, injected, redistributed, or
uploaded. No driver was installed by this investigation.

## 1. Installer forensics

- File: `C:\Users\Admin\Downloads\NVIDIA_app_v11.0.9.603_x64.exe`
- Size: 184,787,896 bytes (177 MiB)
- SHA-256: `AE929F36C07A3D3EBF73CDF6DE275326300A255F32AC07CE23259D8981443E31`
- Authenticode: **Valid** (Signature verified)
- Signer: `CN=NVIDIA Corporation, OU=2008B9F, O=NVIDIA Corporation, L=Santa Clara, S=California, C=US`
- Issuer: DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1
- Timestamp: DigiCert SHA256 RSA4096 Timestamp Responder 2026 1 (Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1)
- PE: PE32+ x64 GUI (`NvidiaAppSetupInt.exe`), FileVersion 1.0.16.0, ProductVersion 11.0.9.603
- Copyright: Copyright c 2011-2025 NVIDIA Corporation
- Installer container: PE resource payload containing a 7z archive (LZMA2/LZMA:20/BCJ2, 831 files, 742,498,978 bytes unpacked)

Evidence commands (PowerShell): `Get-FileHash -Algorithm SHA256`, `Get-AuthenticodeSignature`, PE header read from the e_lfanew/COFF/optional header, 7-Zip listing.

## 2. Relevant recording components (inventory)

The installer contains a ShadowPlay package (`ShadowPlay/ShadowPlay.nvi`, version 11.0.9.0) plus NVIDIA App/Overlay and NvContainer components. Key recording-related files (hashes are SHA-256 of extracted files):

| File | Version / Description | SHA-256 | Signature |
|---|---|---:|---|
| `ShadowPlay/capcore64.dll` | 11.0.9.603, NVIDIA ShadowPlay CAPTURE CORE | `139D73520F57F7E9C99783A7C4B46A09F23CE3A6988B41759F0A713C8EA4CB0F` | Valid |
| `ShadowPlay/nvfp64.dll` | 11.0.9.603, NVIDIA ShadowPlay FrameProvider | `ED6A0E077415B271A3ABADE1DB894381A1141838728203F2A2460166919B3955` | Valid |
| `ShadowPlay/nvspapi64.dll` | 11.0.9.603 (ShadowPlay API) | extracted, signed NVIDIA | Valid |
| `ShadowPlay/nvfcapi64.dll` | 11.0.9.603, NVIDIA App (frame capture API export) | `58947CBF926F2F00F773CCF23877F90B615B0834F682D6534A518FB936D812C3` | Valid |
| `ShadowPlay/nvspcap64.dll` | capture proxy/shim, copied to System32 by NVI | extracted | Valid |
| `ShadowPlay/_nvspcaps64.dll` | NvContainer plugin (`NvPluginGetInfo`) | extracted | Valid |
| `ShadowPlay/_nvspserviceplugin64.dll` | NvContainer service plugin | extracted | Valid |
| `ShadowPlay/nvmf64.dll` | 11.0.9.603, NVIDIA ShadowPlay MP4 file sink | `4AC482BE9F937E94513778446F0B42EBB261ED4762B002FDCEF6A3EF57D2A5EA` | Valid |
| `ShadowPlay/nvspscreenshot64.dll` | screenshot component | extracted | Valid |
| `ShadowPlay/ipccommon64.dll` | 11.0.9.603, NVIDIA IpcCommon | `091208DE372005FE04124632EF967158398573AC00554DB545361A6C19710F84` | Valid |
| `ShadowPlay/nvovapi64.dll` | 11.0.9.603, NVIDIA Overlay API | `C920416AF1B91986F6F9CF610877503597A1A09CFA87292099DE57C11875263B` | Valid |
| `NvApp/CEF/plugins/NVIDIA Overlay/NvCamera.dll` | 11.0.9.603 | `69D39750694FFD537E38693AD6FDACD9107021772A312E8A6736A9D81A18E219` | Valid |
| `NvApp/CEF/plugins/NVIDIA Overlay/ShareServer.dll` | 11.0.9.603 | `50C3B67F554DFABA6846F8ED35A44946BA742FC6A296F1647E0B5C39FF6243A5` | Valid |
| `NvApp/CEF/plugins/NVIDIA Overlay/Gallery.dll` | 11.0.9.603 | `98ED47618E70253A0135D2CF9FBD69C2F3455AAC28378E84797FD3D4C7A6CE4C` | Valid |
| `NvApp/CEF/plugins/NVIDIA Overlay/Rise.dll` | 11.0.9.603 | `70E7CE22ED0EAFD7029C7D5C5E273CE2ED08B23A9AEB459D68FA39DFA14F388E` | Valid |
| `NvApp/CEF/NVIDIA Overlay.exe` | 128.4.13.34 (CEF host), Product 11.0.9.603 | `50FED34407314EBC8C99292F2DDF709D452D74C508C54B108AA5E76D4ABBF7EB` | Valid |
| `NvContainer/x86_64/NvContainer.exe` | NVIDIA Container | `0F0A5352C50D4701D629E7C88A7A45632E76217BDC8E21569AF5D2AB3C345817` | Valid |

`ShadowPlay.nvi` also declares (and the archive contains) `nvsphelper64.exe`,
`nvsphelperplugin64.dll`, `nvspapi64.dll`, `nvspcap.dll`, `nvspcap64.dll`,
`nvspscreenshot64.dll`, `_nvspcaps64.dll`, `_nvspserviceplugin64.dll`,
`ShadowPlayExt.dll`. The NVI installs `nvspcap64.dll` into System32 and
registers NvContainer plugins/services (LocalSystem/User plugins, watchdog,
VirtualAudio.Driver/NvContainer.MessageBus dependencies).

## 3. Capture architecture (evidence-based)

Evidence is from PE exports and printable-string symbols in signed NVIDIA
binaries (no decompiled proprietary source is reproduced).

### Export surface

- `nvspapi64.dll`: `CreateOverlayApiInterface`, `CreateShadowPlayApiInterface`
- `nvspcap64.dll`: `CreateShadowPlayProxyShimInterface`, `QueryShadowPlayDdiShimInterface`, `QueryShadowPlayDdiShimStatus`
- `nvfcapi64.dll`: `NvFcApi_CreateInterface`
- `capcore64.dll`: `NvCreateCaptureCore`
- `nvmf64.dll`: `NvCreateMPEG4MuxSink`
- `nvovapi64.dll`: `NvOverlayApi_CreateInterface`
- `_nvspcaps64.dll`: `NvPluginGetInfo`

### Capture backends (capcore64.dll symbols)

`capcore64.dll` contains class/symbol names for multiple capture backends:
`CVideoCaptureDda` (DXGI Desktop Duplication), `CVideoCaptureWgc` (Windows
Graphics Capture), `CVideoCaptureFbc` (NVFBC/frame-buffer capture path), and
`H264VideoCapture`/`NvFBCToH264HWEncoder`. It also contains scheduler/QoS/queue
symbols (`CaptureScheduler`, `CVideoCaptureScheduler`, `QoSMonitor`,
`CStageBuffer`, `CVideoCapture`, `CFrameProviderDll`).

This indicates NVIDIA's implementation can select among DDA/WGC/FBC-style
capture paths depending on mode/hardware. It does **not** prove that FBC is used
on this exact machine/session.

### Encoding / mux / DVR (capcore64.dll + nvmf64.dll symbols)

Encoder symbols include `CAV1EncodeVideo`, `CH264EncodeVideo`,
`CH265EncodeVideo`, `CStageEncodeVideo`, `IVideoEncode`, and NVENC-style async
bitstream operations (`nvEncCreateBitstreamBuffer`,
`nvEncRegisterAsyncEvent`, lock/unlock bitstream, drain/wait). MF/MFT symbols
are present (`IMFAsyncCallback`/`IMFSample` delegate handlers, `MFMuxer`,
`CNvMFTMuxSink`).

DVR/instant-replay symbols include `GetDVRInfo`, `GetDVRTempBufSize`,
`StartDVRCapture`, `SaveDVRCapture`, and `AVCirularBufferToFileCommiter`
(circular buffer committed to file; typo is in the binary strings). The commit
path references MFMuxer start/finalize and push video/audio sample operations.

`nvmf64.dll` exports `NvCreateMPEG4MuxSink` and contains Android-stagefright
style `MPEG4Writer`/`MediaMuxer` symbols (track/sample/chunk/codec-specific
data handling), consistent with an MP4 file sink.

### Control plane / IPC

`nvspapi64.dll` strings show ShadowPlay/Capture session IPC-style control
(`CreateCaptureSession`, `DestroyCaptureSession`, `CaptureSessionControl`,
`Get/SetCaptureSessionParam`, `FrameCaptureControl`, proxy interface /
`IpcSyncCall` messages). `ipccommon64.dll` and NvContainer plugin packaging
indicate out-of-process component hosting.

### Observed component graph (evidence-based)

`	ext
NVIDIA App Overlay/UI (ShareServer/NvCamera/Gallery/Rise)
    -> nvspapi64.dll (CreateShadowPlayApiInterface / session IPC)
        -> NvContainer + _nvspcaps64/_nvspserviceplugin64 (hosted plugins)
            -> capcore64.dll (NvCreateCaptureCore)
                -> capture: CVideoCaptureDda / CVideoCaptureWgc / CVideoCaptureFbc
                -> encode:  CH264/CH265/CAV1EncodeVideo (NVENC async bitstreams)
                -> DVR:     AVCirularBufferToFileCommiter + MFMuxer
                    -> nvmf64.dll (NvCreateMPEG4MuxSink / MPEG4Writer)

Parallel documented path used by ZECapturator:
WGC / DXGI Desktop Duplication
    -> D3D11 GPU texture (NV12 via video processor)
        -> MF hardware encoder (NVENC MFT)
            -> compressed packet ring buffer (keyframe-aware)
                -> MP4/MKV mux on save (no re-encode)
```

### What is not evidenced / not reusable

- No redistributable/public third-party API for these ShadowPlay DLLs.
- `CreateShadowPlayApiInterface` is a private NVIDIA interface, not a supported
  ZECapturator integration surface.
- `nvfcapi64.dll` export name (`NvFcApi_*`) and FBC class names show NVIDIA
  frame-capture internals, but not a documented, licensed interface for this app.
- No NVIFR/NVFBC SDK headers or license grant are present in this installer.

## 4. Local NVIDIA/runtime capability check (this machine)

Observed (not assumed):

- GPU: NVIDIA GeForce GTX 950 (2 GB, driver 32.0.15.8278 / package 582.78)
- CPU: Intel Core i5-4570, 4 cores / 4 threads
- RAM: 8,554,450,944 bytes (~8 GB)
- OS: Microsoft Windows 11 IoT Enterprise Subscription LTSC, 10.0.26100 (64-bit)
- nvidia-smi: encoder session count/FPS/latency reported 0/0/0 at idle
- Present system DLLs: `C:\Windows\System32\nvEncodeAPI64.dll`,
  `C:\Windows\System32\nvcuda.dll`, `C:\Windows\System32\nvcuvid.dll`,
  `C:\Windows\System32\NvFBC64.dll`, `C:\Windows\System32\NvIFR64.dll`

Interpretation:
- NVENC is available through standard NVIDIA driver interfaces (and is already
  used by ZECapturator through Windows Media Foundation/D3D11).
- Presence of `NvFBC64.dll`/`NvIFR64.dll` does **not** make NVFBC a supported or
  legitimately reusable capture API for this project. NVFBC is restricted/deprecated
  for this use case on modern GeForce/Windows configurations and is not bundled
  with a redistributable SDK/license here. Per mission constraints, no NVFBC
  bypass or private-driver hook is used.

## 5. GTX 950 (Maxwell GM206) practical target

- Prefer H.264 NVENC for maximum compatibility on this GPU.
- HEVC may be available on GM206 NVENC; AV1 is not expected.
- 1080p30 and 1080p60 are the realistic always-safe targets; 1080p100/120 depend
  on measured encoder budget and source load and must not be guaranteed.
- 8 GB system RAM means replay buffer budgets must stay bounded.

## 6. ZECapturator integration decision

ZECapturator already implements the same high-level architecture as ShadowPlay
DVR using supported Windows APIs:

- Capture: Windows Graphics Capture / DXGI Desktop Duplication (`src/capture/`)
- GPU processing: D3D11 video processor + optional GPU tone map/sharpen
- Encode: hardware MF encoder (NVENC/AMF/QSV via MF) with async worker
- Replay buffer: compressed in-memory packet ring buffer with keyframe/GOP-aware
  save window (`src/ring_buffer.rs`)
- Save: mux existing encoded packets to MP4/MKV without re-encode (`src/remuxer/`)
- Audio: WASAPI tracks timestamped in 100ns

Implemented in this change:
- User-selectable capture backend: Automatic / Windows Graphics Capture /
  Desktop Duplication (DXGI).
- "NVIDIA accelerated capture" is intentionally not offered as an available
  backend because no supported, documented, redistributable NVIDIA capture API
  exists for this path; NVIDIA acceleration remains active where supported via
  NVENC encoder selection.
- Low-overhead Instant Replay preset action (keeps existing config model; sets
  safe 1080p60/H.264/CQP defaults and lowers FPS if measured budget is too small).
- Backend choice is wired through capture open/reopen and saved config.

Not implemented (by design): NVFBC/ShadowPlay private DLL integration, process
injection, driver patching, or NVIDIA binary redistribution.
