# WebRTC音频处理模块

从WebRTC项目中抽取的独立音频处理模块。

| 模块 | 说明 | 处理方式 |
| --- | --- | --- |
| [webrtc_aec](webrtc_aec) | AEC3声学回声消除 | 离线WAV文件处理 |
| [webrtc_ns](webrtc_ns) | NS背景噪声抑制 | 离线WAV文件处理 |

两个模块均只依赖C++11标准库与数学库，内部以`float`样本（范围[-1, 1]）进行运算。

## 目录结构

```
webrtc/
├── webrtc_aec/                 # 回声消除（AEC3）
│   ├── include/                # WebRTC头文件（api、modules、rtc_base等）
│   ├── src/
│   │   ├── aec3/               # AEC3核心实现
│   │   ├── main.cpp            # 示例：WAV文件回声消除
│   │   ├── main_base.cpp       # 最小实例化示例
│   │   ├── main_simple.cpp     # 带详细日志的WAV读写调试版
│   │   ├── audio_buffer.cc
│   │   ├── high_pass_filter.cc
│   │   └── logging/
│   └── CMakeLists.txt
└── webrtc_ns/                  # 噪声抑制（NS）
    ├── include/webrtc/         # NS头文件
    ├── src/
    │   ├── ns/                 # NS核心实现
    │   └── main.cpp            # 示例程序
    ├── CMakeLists.txt
    ├── Makefile
    ├── generate_test_wav.py    # 生成测试WAV脚本
    └── README.md               # 模块详细说明
```

## webrtc_aec：回声消除

基于WebRTC AEC3（Acoustic Echo Cancellation 3），从采集信号中消除扬声器播放产生的回声，包含延迟估计、自适应FIR滤波、残余回声抑制、舒适噪声生成等完整流程。

### 特性

- 双讲检测，避免近端说话时误伤语音
- 回声路径延迟估计与渲染延迟控制
- 粗滤波与精滤波两级自适应滤波
- 残余回声估计与频域抑制增益
- 支持单/多通道渲染与采集（示例为单声道）

### 编译

```bash
cd webrtc_aec
cmake -S . -B build
cmake --build build --config Release
```

Windows（NMake/MSVC）下可执行文件位于`build/webrtc_aec.exe`。

### 使用

```bash
webrtc_aec <render.wav> <capture.wav> <output.wav>
```

- `render.wav`：远端参考信号（扬声器播放的内容）
- `capture.wav`：近端采集信号（含回声）
- `output.wav`：回声消除后的输出

示例程序按10ms帧调用`EchoCanceller3::ProcessCapture()`，输入输出均为16bit PCM、单声道，且两个输入文件采样率必须一致。

### 集成

1. 将`webrtc_aec/include`加入头文件搜索路径；
2. 编译`src`下的`.cc`文件（含`src/aec3`、`src/logging`）；
3. 使用[echo_canceller3.h](webrtc_aec/include/modules/audio_processing/aec3/echo_canceller3.h)中的`EchoCanceller3`接口，配合`AudioBuffer`按帧处理。

## webrtc_ns：噪声抑制

基于WebRTC NS模块，通过频域噪声估计与维纳滤波抑制背景噪声，适用于语音通话、录音降噪等场景。

### 特性

- 频域噪声抑制，支持16kHz、32kHz、48kHz采样率
- 支持单通道与多通道音频
- 四档降噪强度：6dB、12dB、18dB、21dB
- 实时噪声估计与语音存在概率估计
- 两阶段API：`Analyze()`分析与`Process()`处理

### 编译

```bash
cd webrtc_ns
cmake -S . -B build
cmake --build build
```

Linux/macOS下也可直接使用Makefile：

```bash
cd webrtc_ns
make
```

### 使用

```bash
webrtc_ns_example [input.wav] [output.wav] [-l 6|12|18|21]
```

- 不提供`input.wav`时，程序自动生成440Hz正弦波叠加白噪声的测试信号，并打印输入/输出SNR与降噪量；
- 提供`input.wav`时逐帧处理整段音频，输出降噪后的WAV；
- `-l`指定降噪档位，默认12dB。

### 集成

1. 将`webrtc_ns/include/webrtc`加入头文件搜索路径；
2. 编译`src/ns`下的所有`.cc`文件；
3. 使用[noise_suppressor.h](webrtc_ns/include/webrtc/modules/audio_processing/ns/noise_suppressor.h)中的`NoiseSuppressor`，按`Analyze()` → `Process()`顺序逐帧调用。

## 输入输出格式

- WAV容器，PCM编码，16bit位深
- 样本在内部统一转换为`float`（`int16 / 32768.0f`）
- AEC示例仅支持单声道；NS示例按文件头读取采样率与通道数
- 处理帧长默认160样本（16kHz下为10ms）

## 注意事项

- AEC示例中帧长固定为160样本（`kFrameSize`），因此实际按16kHz设计；若使用48kHz等采样率，需同步调整帧长，否则结果不正确；
- AEC对渲染与采集两路信号的采样率一致性有要求，且示例不支持立体声；
- NS降噪需要若干帧收敛，前几帧效果可能不明显；
- NS的`Analyze()`建议在AEC之前调用，避免把舒适噪声当作背景噪声分析；
- 仓库中的`build*/`目录与`test*.wav`、`*.exe`为历史构建/测试产物，可安全清理。

