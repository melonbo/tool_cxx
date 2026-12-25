#include "noise_suppression_xcore.h"
#include <string.h>
#include <math.h>
#include <stdio.h>

#define kShiftDown 2
#define kShiftRound 1

static __inline WebRtc_Word32 WebRtc_MulSqrtS(WebRtc_Word16 x, WebRtc_Word16 y) {
    WebRtc_Word32 s = (WebRtc_Word32)x * y + 16384;
    WebRtc_Word32 tmp = (WebRtc_Word32)sqrt((double)(s >> 15) + 16384);
    return tmp;
}

static __inline WebRtc_Word32 WebRtc_DivSqrtS(WebRtc_Word32 x, WebRtc_Word32 y) {
    if (y == 0) y = 1;
    WebRtc_Word32 s = (x + 1) / (y + 1);
    return (WebRtc_Word32)sqrt((double)s);
}

static __inline WebRtc_Word32 WebRtc_SquareS(WebRtc_Word16 x) {
    return (WebRtc_Word32)x * x;
}

void WebRtcNsX_Create(NSXHandle* NS_inst) {
    memset(NS_inst, 0, sizeof(NSXHandle));
}

WebRtc_Word16 WebRtcNsX_Init(NSXHandle* NS_inst, WebRtc_Word32 fs) {
    int i;
    if (NS_inst == NULL) return -1;
    if (fs != 16000 && fs != 32000 && fs != 48000) return -1;

    NS_inst->fs = fs;
    NS_inst->block_len = fs / 100;
    memset(NS_inst->analysisBuf, 0, sizeof(NS_inst->analysisBuf));
    memset(NS_inst->outBuf, 0, sizeof(NS_inst->outBuf));

    for (i = 0; i < NS_inst->block_len; i++) {
        NS_inst->noise[i] = 8192;
    }
    NS_inst->initFlag = 1;
    return 0;
}

WebRtc_Word16 WebRtcNsX_Process(NSXHandle* NS_inst,
                                const WebRtc_Word16* in,
                                WebRtc_Word16* out,
                                int policy) {
    int i;
    WebRtc_Word32 ftmp[NSPPX_MAX_BLOCK_LEN];
    WebRtc_Word32 ftmp2[NSPPX_MAX_BLOCK_LEN];
    WebRtc_Word16 block_len = NS_inst->block_len;

    if (NS_inst == NULL || in == NULL || out == NULL) return -1;

    // 滑动窗口
    memmove(&NS_inst->analysisBuf[0], &NS_inst->analysisBuf[block_len],
            (2 * block_len) * sizeof(WebRtc_Word16));
    memcpy(&NS_inst->analysisBuf[2 * block_len], in, block_len * sizeof(WebRtc_Word16));

    if (NS_inst->initFlag) {
        for (i = 0; i < block_len; i++) NS_inst->noise[i] = 8192;
        NS_inst->initFlag = 0;
    }

    // 计算能量
    for (i = 0; i < block_len; i++) {
        WebRtc_Word32 tmp = NS_inst->analysisBuf[i + block_len];
        ftmp[i] = WebRtc_SquareS((WebRtc_Word16)tmp);
    }

    // 计算增益
    for (i = 0; i < block_len; i++) {
        WebRtc_Word32 power = ftmp[i];
        WebRtc_Word32 noise = NS_inst->noise[i];
        WebRtc_Word32 gain;
        
        // 计算信噪比
        WebRtc_Word32 snr = power / (noise + 1);
        
        if (snr > 4) {  // 高信噪比，较少降噪
            gain = WebRtc_DivSqrtS(power - noise, power);
        } else if (snr > 1) {  // 中等信噪比，适度降噪
            gain = WebRtc_DivSqrtS((power - noise) >> 1, power);
        } else {  // 低信噪比，更多降噪
            gain = WebRtc_DivSqrtS(noise >> 2, power + 1);
        }
        
        // 根据降噪强度调整增益
        if (policy == 0) {  // 弱降噪
            gain = (gain * 3 + 16384) >> 2;  // 增益向 1 靠拢
        } else if (policy == 2) {  // 强降噪
            gain = (gain * 5) >> 2;  // 增益进一步降低
        }
        
        ftmp2[i] = gain;

        printf("Frame %d: noise=%d, power=%d, gain=%d\n", 
       i, NS_inst->noise[i], power, gain);
    }

    // 简单的语音检测
    WebRtc_Word32 total_power = 0;
    for (i = 0; i < block_len; i++) {
        total_power += ftmp[i];
    }
    WebRtc_Word32 avg_power = total_power / block_len;
    WebRtc_Word32 noise_power = 0;
    for (i = 0; i < block_len; i++) {
        noise_power += NS_inst->noise[i];
    }
    WebRtc_Word32 avg_noise = noise_power / block_len;
    int is_voice = (avg_power > avg_noise * 3);  // 简单的语音检测阈值

    // 输出处理
    for (i = 0; i < block_len; i++) {
        WebRtc_Word32 gain = ftmp2[i];
        WebRtc_Word32 s = NS_inst->analysisBuf[i + block_len];
        
        // 如果是语音，减少降噪程度
        if (is_voice) {
            gain = (gain * 3 + 16384) >> 2;  // 增益向 1 靠拢
        }
        
        NS_inst->outBuf[i] = (WebRtc_Word16)((s * gain) >> 14);
    }

    // 更新噪声
    for (i = 0; i < block_len; i++) {
        WebRtc_Word32 power = ftmp[i];
        WebRtc_Word32 noise = NS_inst->noise[i];
        
        // 更复杂的噪声估计：使用自适应学习率
        if (power < noise) {
            // 噪声降低时，学习率较高
            NS_inst->noise[i] = (noise * 7 + power) >> 3;  // 学习率 1/8
        } else {
            // 噪声增加时，学习率较低
            NS_inst->noise[i] = (noise * 15 + power) >> 4;  // 学习率 1/16
        }
    }

    memcpy(out, NS_inst->outBuf, block_len * sizeof(WebRtc_Word16));
    return 0;
}
