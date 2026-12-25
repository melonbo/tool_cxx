#include "webrtc_ns.h"
#include <stdio.h>
#include <stdlib.h>

int main() {
    // 1. 参数
    int sample_rate = 16000;
    int frame_size = sample_rate / 100;  // 10ms 帧

    // 2. 创建降噪器
    void* ns = WebRtcNs_Create(sample_rate);
    WebRtcNs_Init(ns, sample_rate);
    WebRtcNs_set_policy(ns, 2);  // 降噪强度：强

    // 3. 打开输入 PCM 和输出 PCM
    FILE* fin = fopen("input.pcm", "rb");
    FILE* fout = fopen("output.pcm", "wb");

    short input[frame_size];
    short output[frame_size];

    // 4. 逐帧降噪
    while (fread(input, sizeof(short), frame_size, fin) == frame_size) {
        WebRtcNs_Process(ns, &input, 1, &output);
        fwrite(output, sizeof(short), frame_size, fout);
    }

    // 5. 释放
    WebRtcNs_Free(ns);
    fclose(fin);
    fclose(fout);
    return 0;
}
