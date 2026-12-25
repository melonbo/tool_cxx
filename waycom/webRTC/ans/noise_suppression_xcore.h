#ifndef NOISE_SUPPRESSION_XCORE_H_
#define NOISE_SUPPRESSION_XCORE_H_

#include <stdint.h>

// 标准类型重定义（修复编译错误）
typedef int16_t WebRtc_Word16;
typedef int32_t WebRtc_Word32;
typedef uint32_t WebRtc_UWord32;

#define NSPPX_MAX_BLOCK_LEN 480

typedef struct NSXHandle_ {
    int32_t fs;
    int32_t block_len;
    int32_t initFlag;
    WebRtc_Word16 analysisBuf[3 * NSPPX_MAX_BLOCK_LEN];
    WebRtc_Word16 outBuf[NSPPX_MAX_BLOCK_LEN];
    WebRtc_Word32 noise[NSPPX_MAX_BLOCK_LEN];
} NSXHandle;

void WebRtcNsX_Create(NSXHandle* NS_inst);
WebRtc_Word16 WebRtcNsX_Init(NSXHandle* NS_inst, WebRtc_Word32 fs);
WebRtc_Word16 WebRtcNsX_Process(NSXHandle* NS_inst,
                                const WebRtc_Word16* in,
                                WebRtc_Word16* out,
                                int policy);

#endif
