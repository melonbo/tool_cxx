#ifndef WEBRTC_NS_H
#define WEBRTC_NS_H

#ifdef __cplusplus
extern "C" {
#endif

void* WebRtcNs_Create(int sample_rate);
int WebRtcNs_Init(void* handle, int sample_rate);
int WebRtcNs_Free(void* handle);
int WebRtcNs_set_policy(void* handle, int mode);
int WebRtcNs_Process(void* handle, const short* const* frame,
                     int nrFrames, short* const* out);

#ifdef __cplusplus
}
#endif

#endif
