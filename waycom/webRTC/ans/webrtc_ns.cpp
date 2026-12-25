#include "webrtc_ns.h"
#include "noise_suppression_xcore.h"
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

struct NsHandle_ {
    NSXHandle xcore;
    int sample_rate;
    int policy;  // 0: 弱, 1: 中, 2: 强
};

void* WebRtcNs_Create(int sample_rate) {
    if (sample_rate != 16000 && sample_rate != 32000 && sample_rate != 48000) {
        return NULL;
    }

    NsHandle_* ns = (NsHandle_*)malloc(sizeof(NsHandle_));
    if (!ns) return NULL;

    memset(&ns->xcore, 0, sizeof(NSXHandle));
    ns->sample_rate = sample_rate;
    ns->policy = 2;  // 默认使用强降噪

    WebRtcNsX_Create(&ns->xcore);
    return ns;
}

int WebRtcNs_Init(void* handle, int sample_rate) {
    if (!handle) return -1;

    NsHandle_* ns = (NsHandle_*)handle;
    if (ns->sample_rate != sample_rate) return -1;

    return WebRtcNsX_Init(&ns->xcore, sample_rate);
}

int WebRtcNs_Free(void* handle) {
    if (!handle) return -1;

    NsHandle_* ns = (NsHandle_*)handle;
    free(ns);
    return 0;
}

int WebRtcNs_set_policy(void* handle, int mode) {
    if (!handle) return -1;
    
    NsHandle_* ns = (NsHandle_*)handle;
    // 存储降噪强度，供后续使用
    ns->policy = mode;
    return 0;
}

int WebRtcNs_Process(void* handle, const short* const* frame,
                     int nrFrames, short* const* out) {
    if (!handle || !frame || !out) return -1;

    NsHandle_* ns = (NsHandle_*)handle;
    return WebRtcNsX_Process(&ns->xcore, frame[0], out[0], ns->policy);
}

#ifdef __cplusplus
}
#endif
