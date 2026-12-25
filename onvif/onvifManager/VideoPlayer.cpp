// VideoPlayer.cpp
#include "VideoPlayer.h"
#include <iostream>
#include <chrono>
#include <sstream>

VideoPlayer::VideoPlayer(QObject* parent) 
    : QObject(parent) {
    // 注册所有编解码器
    avdevice_register_all();
}

VideoPlayer::~VideoPlayer() {
    stop();
    cleanup();
}

bool VideoPlayer::initialize(const DeviceInfo& device, const std::string& profileToken) {
    device_ = device;
    profileToken_ = profileToken;
    
    // 查找对应的Profile
    for (const auto& profile : device.profiles) {
        if (profile.token == profileToken || profileToken.empty()) {
            rtspUrl_ = profile.rtspUrl;
            videoWidth_ = profile.width;
            videoHeight_ = profile.height;
            break;
        }
    }
    
    if (rtspUrl_.empty()) {
        if (!device.profiles.empty()) {
            rtspUrl_ = device.profiles[0].rtspUrl;
            videoWidth_ = device.profiles[0].width;
            videoHeight_ = device.profiles[0].height;
        } else {
            emit errorOccurred("No RTSP URL available");
            return false;
        }
    }
    
    return true;
}

bool VideoPlayer::play() {
    if (playing_) {
        return true;
    }
    
    updateStatus(PlayerStatus::Connecting);
    
    // 启动播放线程
    playing_ = true;
    paused_ = false;
    playbackThread_ = std::thread(&VideoPlayer::playbackThread, this);
    
    return true;
}

bool VideoPlayer::stop() {
    if (!playing_) {
        return true;
    }
    
    playing_ = false;
    paused_ = false;
    
    // 停止录像
    if (recording_) {
        stopRecording();
    }
    
    // 唤醒播放线程
    playCond_.notify_all();
    
    if (playbackThread_.joinable()) {
        playbackThread_.join();
    }
    
    updateStatus(PlayerStatus::Stopped);
    
    return true;
}

void VideoPlayer::playbackThread() {
    // 连接流
    if (!connectStream()) {
        playing_ = false;
        updateStatus(PlayerStatus::Error);
        emit errorOccurred("Failed to connect to stream");
        return;
    }
    
    // 设置解码器
    if (!setupDecoders()) {
        playing_ = false;
        updateStatus(PlayerStatus::Error);
        emit errorOccurred("Failed to setup decoders");
        return;
    }
    
    updateStatus(PlayerStatus::Playing);
    
    AVPacket* packet = av_packet_alloc();
    AVFrame* frame = av_frame_alloc();
    
    if (!packet || !frame) {
        playing_ = false;
        updateStatus(PlayerStatus::Error);
        emit errorOccurred("Failed to allocate packet/frame");
        return;
    }
    
    // 计算帧间隔
    AVRational timeBase = formatCtx_->streams[videoStreamIndex_]->time_base;
    AVRational frameRate = av_guess_frame_rate(formatCtx_, 
                                              formatCtx_->streams[videoStreamIndex_], 
                                              nullptr);
    
    int64_t frameDelay = 0;
    if (frameRate.num && frameRate.den) {
        frameDelay = av_rescale_q(1, {frameRate.den, frameRate.num}, timeBase);
    }
    
    frameRate_ = frameRate.num ? static_cast<float>(frameRate.num) / frameRate.den : 0;
    emit frameRateChanged(frameRate_);
    
    int64_t nextPts = 0;
    
    while (playing_) {
        if (paused_) {
            std::unique_lock<std::mutex> lock(playMutex_);
            playCond_.wait_for(lock, std::chrono::milliseconds(10));
            continue;
        }
        
        // 读取数据包
        int ret = av_read_frame(formatCtx_, packet);
        if (ret < 0) {
            if (ret == AVERROR_EOF) {
                // 流结束，重新开始
                av_seek_frame(formatCtx_, -1, 0, AVSEEK_FLAG_BACKWARD);
                continue;
            } else {
                // 读取错误，短暂等待后重试
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }
        }
        
        // 处理视频包
        if (packet->stream_index == videoStreamIndex_) {
            if (decodeVideoPacket(packet)) {
                totalFrames_++;
                
                // 控制播放速度
                if (frameDelay > 0) {
                    if (packet->pts != AV_NOPTS_VALUE) {
                        if (nextPts != 0) {
                            int64_t delay = packet->pts - nextPts;
                            if (delay > 0 && delay < 1000000) {
                                std::this_thread::sleep_for(
                                    std::chrono::microseconds(delay));
                            }
                        }
                        nextPts = packet->pts + frameDelay;
                    }
                }
            }
        }
        // 处理音频包
        else if (packet->stream_index == audioStreamIndex_ && audioCodecCtx_) {
            decodeAudioPacket(packet);
        }
        
        av_packet_unref(packet);
    }
    
    // 清理
    av_frame_free(&frame);
    av_packet_free(&packet);
    
    cleanup();
}

bool VideoPlayer::connectStream() {
    // 设置连接选项
    AVDictionary* options = nullptr;
    av_dict_set(&options, "rtsp_transport", "tcp", 0);
    av_dict_set(&options, "stimeout", "5000000", 0);  // 5秒超时
    av_dict_set(&options, "buffer_size", "1024000", 0);
    
    // 添加认证信息
    if (!device_.username.empty() && !device_.password.empty()) {
        std::string auth = device_.username + ":" + device_.password;
        av_dict_set(&options, "authorization", auth.c_str(), 0);
    }
    
    // 打开输入流
    formatCtx_ = avformat_alloc_context();
    if (!formatCtx_) {
        av_dict_free(&options);
        return false;
    }
    
    int ret = avformat_open_input(&formatCtx_, rtspUrl_.c_str(), nullptr, &options);
    av_dict_free(&options);
    
    if (ret < 0) {
        avformat_free_context(formatCtx_);
        formatCtx_ = nullptr;
        return false;
    }
    
    // 获取流信息
    ret = avformat_find_stream_info(formatCtx_, nullptr);
    if (ret < 0) {
        return false;
    }
    
    // 查找视频流
    videoStreamIndex_ = av_find_best_stream(formatCtx_, AVMEDIA_TYPE_VIDEO, -1, -1, nullptr, 0);
    if (videoStreamIndex_ < 0) {
        return false;
    }
    
    // 查找音频流
    audioStreamIndex_ = av_find_best_stream(formatCtx_, AVMEDIA_TYPE_AUDIO, -1, -1, nullptr, 0);
    
    return true;
}

bool VideoPlayer::setupDecoders() {
    // 设置视频解码器
    if (videoStreamIndex_ >= 0) {
        AVStream* videoStream = formatCtx_->streams[videoStreamIndex_];
        const AVCodec* videoCodec = avcodec_find_decoder(videoStream->codecpar->codec_id);
        
        if (!videoCodec) {
            return false;
        }
        
        videoCodecCtx_ = avcodec_alloc_context3(videoCodec);
        if (!videoCodecCtx_) {
            return false;
        }
        
        int ret = avcodec_parameters_to_context(videoCodecCtx_, videoStream->codecpar);
        if (ret < 0) {
            return false;
        }
        
        // 尝试硬件加速
        setupHardwareAcceleration();
        
        // 打开解码器
        ret = avcodec_open2(videoCodecCtx_, videoCodec, nullptr);
        if (ret < 0) {
            return false;
        }
        
        // 更新视频信息
        videoWidth_ = videoCodecCtx_->width;
        videoHeight_ = videoCodecCtx_->height;
        emit videoSizeChanged(videoWidth_, videoHeight_);
    }
    
    // 设置音频解码器
    if (audioStreamIndex_ >= 0) {
        AVStream* audioStream = formatCtx_->streams[audioStreamIndex_];
        const AVCodec* audioCodec = avcodec_find_decoder(audioStream->codecpar->codec_id);
        
        if (audioCodec) {
            audioCodecCtx_ = avcodec_alloc_context3(audioCodec);
            if (audioCodecCtx_) {
                if (avcodec_parameters_to_context(audioCodecCtx_, audioStream->codecpar) >= 0) {
                    avcodec_open2(audioCodecCtx_, audioCodec, nullptr);
                }
            }
        }
    }
    
    return true;
}

bool VideoPlayer::decodeVideoPacket(AVPacket* packet) {
    int ret = avcodec_send_packet(videoCodecCtx_, packet);
    if (ret < 0) {
        return false;
    }
    
    AVFrame* frame = av_frame_alloc();
    if (!frame) {
        return false;
    }
    
    while (ret >= 0) {
        ret = avcodec_receive_frame(videoCodecCtx_, frame);
        if (ret == AVERROR(EAGAIN) || ret == AVERROR_EOF) {
            break;
        } else if (ret < 0) {
            av_frame_free(&frame);
            return false;
        }
        
        // 显示帧
        displayVideoFrame(frame);
        
        // 录像处理
        if (recording_) {
            writeRecordingFrame(frame, packet);
        }
        
        av_frame_unref(frame);
    }
    
    av_frame_free(&frame);
    return true;
}

bool VideoPlayer::startRecording(const std::string& filename) {
    if (recording_) {
        return false;
    }
    
    recordFilename_ = filename;
    
    if (!initRecording()) {
        return false;
    }
    
    recording_ = true;
    recordStartTime_ = av_gettime();
    recordedFrames_ = 0;
    
    emit recordingStarted(filename);
    
    return true;
}

bool VideoPlayer::initRecording() {
    // 创建输出格式上下文
    int ret = avformat_alloc_output_context2(&recordFormatCtx_, nullptr, 
                                             nullptr, recordFilename_.c_str());
    if (ret < 0 || !recordFormatCtx_) {
        return false;
    }
    
    // 创建输出流
    AVStream* outStream = avformat_new_stream(recordFormatCtx_, nullptr);
    if (!outStream) {
        return false;
    }
    
    // 复制编解码参数
    ret = avcodec_parameters_copy(outStream->codecpar, 
                                 formatCtx_->streams[videoStreamIndex_]->codecpar);
    if (ret < 0) {
        return false;
    }
    
    outStream->time_base = formatCtx_->streams[videoStreamIndex_]->time_base;
    
    // 打开输出文件
    if (!(recordFormatCtx_->oformat->flags & AVFMT_NOFILE)) {
        ret = avio_open(&recordFormatCtx_->pb, recordFilename_.c_str(), AVIO_FLAG_WRITE);
        if (ret < 0) {
            return false;
        }
    }
    
    // 写入文件头
    ret = avformat_write_header(recordFormatCtx_, nullptr);
    if (ret < 0) {
        return false;
    }
    
    return true;
}