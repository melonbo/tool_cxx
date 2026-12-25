#include "playback.h"
#include <unistd.h>
#include <sys/prctl.h>
using namespace std;
QList <t_record_info> video_list;


void printData2(uint8_t* data, int len)
{
    for(int i=0; i<len; i++)
    {
        printf("%02x ", data[i]);
    }
    printf("\n");
}

struct rtp_header{
    unsigned char cc:4;
    unsigned char x:1;
    unsigned char p:1;
    unsigned char v:2;

    unsigned char pt:7;
    unsigned char m:1;

    unsigned short sequence_number;
    unsigned int timestamp;
    unsigned int ssrc;
};

void init_rtp_header(struct rtp_header *h){
    h->v = 2;
    h->p = 0;
    h->x = 0;
    h->cc = 0;
    h->m = 0;
    h->pt = 33;
    h->sequence_number = 123;
    h->timestamp = 123;
    h->ssrc = 123;
}

#include <netinet/in.h>
void sequence_number_increase(struct rtp_header *header){
    unsigned short sequence = ntohs(header->sequence_number);
    sequence++;
    header->sequence_number = htons(sequence);
}

PlayBack::PlayBack()
{
    strcpy(file_url, "/mnt/hgfs/video/QD3-012-07-20160812-100000.mp4");
    init_rtp_header((struct rtp_header*)buf);
    count = sizeof(struct rtp_header);
}

int PlayBack::open(char *url)
{
    char buf[1024];
    printf("open playback file %s\n", url);
    int ret = 0, got_frame;

    if (ret=avformat_open_input(&fmt_ctx, url, NULL, NULL) < 0) {
        fprintf(stderr, "Could not open source file %s\n", src_filename);
        av_strerror(ret, buf, 1024);
        printf("Couldn't open file %s: %d(%s)", url, ret, buf);
        return 1;
    }

    printf("avformat_open_input success, ret=%d, %p\n", ret, &fmt_ctx);

    if (avformat_find_stream_info(fmt_ctx, NULL) < 0) {
        printf("Could not find stream information\n");
        return 1;
    }

    printf("avformat_find_stream_info success\n");
    if (open_codec_context(&video_stream_idx, &video_dec_ctx, fmt_ctx, AVMEDIA_TYPE_VIDEO) >= 0) {
        video_stream = fmt_ctx->streams[video_stream_idx];
    }

    if (open_codec_context(&audio_stream_idx, &audio_dec_ctx, fmt_ctx, AVMEDIA_TYPE_AUDIO) >= 0) {
        audio_stream = fmt_ctx->streams[audio_stream_idx];
    }

    av_dump_format(fmt_ctx, 0, src_filename, 0);

    if (!audio_stream && !video_stream) {
        fprintf(stderr, "Could not find audio or video stream in the input, aborting\n");
        ret = 1;
        return 1;
    }

    frame = av_frame_alloc();
    if (!frame) {
        fprintf(stderr, "Could not allocate frame\n");
        ret = AVERROR(ENOMEM);
        return 1;
    }
    printf("av_frame_alloc success\n");
    /* initialize packet, set data to NULL, let the demuxer fill it */
    av_init_packet(&pkt);
    pkt.data = NULL;
    pkt.size = 0;

    if (video_stream)
        printf("Demuxing video from file '%s' into '%s'\n", src_filename, video_dst_filename);
    if (audio_stream)
        printf("Demuxing audio from file '%s' into '%s'\n", src_filename, audio_dst_filename);

    return 0;
}

int PlayBack::open_codec_context(int *stream_idx, AVCodecContext **dec_ctx, AVFormatContext *fmt_ctx, enum AVMediaType type)
{
    int ret, stream_index;
    AVStream *st;
    AVCodec *dec = NULL;
    AVDictionary *opts = NULL;

    ret = av_find_best_stream(fmt_ctx, type, -1, -1, NULL, 0);
    if (ret < 0) {
        fprintf(stderr, "Could not find %s stream in input file '%s'\n",
                av_get_media_type_string(type), src_filename);
        return ret;
    } else {
        stream_index = ret;
        st = fmt_ctx->streams[stream_index];

        /* find decoder for the stream */
        dec = avcodec_find_decoder(st->codecpar->codec_id);
        if (!dec) {
            fprintf(stderr, "Failed to find %s codec\n",
                    av_get_media_type_string(type));
            return AVERROR(EINVAL);
        }

        /* Allocate a codec context for the decoder */
        *dec_ctx = avcodec_alloc_context3(dec);
        if (!*dec_ctx) {
            fprintf(stderr, "Failed to allocate the %s codec context\n",
                    av_get_media_type_string(type));
            return AVERROR(ENOMEM);
        }

        /* Copy codec parameters from input stream to output codec context */
        if ((ret = avcodec_parameters_to_context(*dec_ctx, st->codecpar)) < 0) {
            fprintf(stderr, "Failed to copy %s codec parameters to decoder context\n",
                    av_get_media_type_string(type));
            return ret;
        }

        /* Init the decoders, with or without reference counting */
        av_dict_set(&opts, "refcounted_frames", refcount ? "1" : "0", 0);
        if ((ret = avcodec_open2(*dec_ctx, dec, &opts)) < 0) {
            fprintf(stderr, "Failed to open %s codec\n",
                    av_get_media_type_string(type));
            return ret;
        }
        *stream_idx = stream_index;
    }

    return 0;
}

int PlayBack::decode_packet(int *got_frame, int cached)
{
    int ret = 0;
    int decoded = pkt.size;

    *got_frame = 0;
    unsigned char data[1024];
    memset(data, 0, 100);
    memcpy(data, pkt.data, 6);
    if((data[3]==1)&&(data[4] != 97)&&(data[4] != 103))
    {
        printf("ccccccc\n");
    }


    if (pkt.stream_index == video_stream_idx) {
        /* decode video frame */
        ret = avcodec_decode_video2(video_dec_ctx, frame, got_frame, &pkt);
        if (ret < 0) {
            printf("Error decoding video frame %d\n", ret);
            return ret;
        }

        if (*got_frame) {

            if (frame->width != width || frame->height != height ||
                frame->format != pix_fmt) {
                /* To handle this change, one could call av_image_alloc again and
                 * decode the following frames into another rawvideo file. */
                fprintf(stderr, "Error: Width, height and pixel format have to be "
                        "constant in a rawvideo file, but the width, height or "
                        "pixel format of the input video changed:\n"
                        "old: width = %d, height = %d, format = %s\n"
                        "new: width = %d, height = %d, format = %s\n",
                        width, height, "av_get_pix_fmt_name(pix_fmt)",
                        frame->width, frame->height,
                        "av_get_pix_fmt_name(frame->format)");
                return -1;
            }

            printf("video_frame%s n:%d coded_n:%d\n",
                   cached ? "(cached)" : "",
                   video_frame_count++, frame->coded_picture_number);
        }
    } else if (pkt.stream_index == audio_stream_idx) {
        /* decode audio frame */
    }

    /* If we use frame reference counting, we own the data and need
     * to de-reference it when we don't use it anymore */
    if (*got_frame && refcount)
        av_frame_unref(frame);

    return decoded;
}

bool PlayBack::get_nalu(Nalu* target)
{
    mutex_nalu.lock();

    if(mNalu.length>0 && mNalu.length<1024*1024)
    {
        if(target == nullptr)
        {
            mutex_nalu.unlock();
            return false;
        }

        target->length = mNalu.length;
        target->type = mNalu.type;
        target->frame_index = mNalu.frame_index;
        target->timestamp = mNalu.timestamp;
        //printf("==============%p %p %d\n", target->packet, mNalu.packet, mNalu.length);
        memcpy(target->packet, mNalu.packet, mNalu.length);

//        if(host_device.key_a)
            printf("-- use a nalu %d, size %d, pid=%d\n", mNalu.frame_index, mNalu.length, pid);
        mNalu.length = 0;
        mutex_nalu.unlock();
        return true;
    }
    else
    {
        mutex_nalu.unlock();
        return false;
    }
}

void PlayBack::naluListClear()
{
    while(nalu_list.size())
    {
        Nalu* nalu = nalu_list.front();
        free(nalu->packet);
        nalu_list.pop_front();
    }
}

uint8_t nalu_header_4[4] = {0x00, 0x00, 0x00, 0x01};
bool hasNaluHeader(uint8_t* data)
{
    return memcmp(data, nalu_header_4, 4)==0;
}

void PlayBack::run()
{
    int ret = 0, got_frame;
    int naluNum;
    int lastNaluPos = 0;
    int naluIndex = 0;
    int naluHeadLen;
    int naluType;

    mIsThreadRunning = true;
    printf("PlayBack start run\n");
    /* read frames from the file */
    unsigned char data[1024*1024];
    mNalu.length = 0;
    mNalu.frame_index = 0;
    mNalu.packet = (char *)malloc(1024*1024);
    mFinished = false;
    isRunning = true;
printf("read frame from file ... ..., mFinished=%d\n", mFinished);
    FILE *file = fopen("1.264", "wb");

    if(seek_later)
    {
        printf("seek later start\n");
        seek_late(seek_pos_later);
        seek_pos_later = 0;
        seek_later = 0;
    }
    pid = pthread_self();

    int packet_num = 0;
    while (isRunning) {
        if(mFinished) break;
        if(seek_later) break;

        if(mNalu.length)
        {
            usleep(1000);
            continue;
        }
        printf("mNalu.length %d\n", mNalu.length);

        ret = av_read_frame(fmt_ctx, &pkt);
        printf("av read frame size %d\n", pkt.size);
        if(ret < 0)
        {
            printf("################# av_read_frame error, mFinished=%d\n", mFinished);
            break;
        }

        if(pkt.size < 4)
        {
            printf("pkt.size < 4\n");
            continue;
        }

//        if(pkt.size>100)
//            memcpy(data, pkt.data, 100);

        if(pkt.stream_index == video_stream_idx)
        {
            packet_num += 1;
            if(packet_num==101)
            {
//                sleep(2);
//                exit(0);
            }
            mutex_nalu.lock();
            if(mNalu.frame_index==0)
            {
                time_stamp_start = pkt.pts*av_q2d(fmt_ctx->streams[video_stream_idx]->time_base);
            }

            //printf("------------ pts %ld, duration %ld\n", pkt.pts, pkt.duration);
            //printf("---------- stream_index=%d-%d, video frame %d, timestamp %f, duration %f\n", pkt.stream_index, video_stream_idx, mNalu.frame_index, pkt.pts*av_q2d(fmt_ctx->streams[video_stream_idx]->time_base), pkt.duration*av_q2d(fmt_ctx->streams[video_stream_idx]->time_base));
            naluHeadLen = getNaluHeadLen(pkt.data);
            if(naluHeadLen==0)
            {
                printf("nalu head len = 0, data len %d\n", pkt.size);
                continue;
            }

//            static int num_1 = 0;
//            num_1+=1;
//            if(num_1 == 5) exit(0);
//            printf("11111111111111 %d, %d\n", num_1, mNalu.length);
//            fwrite(pkt.data+naluHeadLen, sizeof(char), pkt.size-naluHeadLen, file);

            ret = removeNaluSei(pkt.data, pkt.size, data, &naluType);
            printf("after remove nalu size %d %d\n", pkt.size, ret);

            gettimeofday(&mNalu.timestamp, NULL);
            mNalu.type = NaluType(naluType);


//            static int num_0 = 0;
//            num_0 += ret;
//            printf("0000000000000 size %d\n", num_0);

//            if(hasNaluHeader(data))
//            {
//                mNalu.length = ret-4;
//                memcpy(mNalu.packet, data+4, ret-4);
//            }
//            else
            {
                memcpy(mNalu.packet, data, ret);
                mNalu.length = ret;
            }

            printData2(data, 200);

            if(mNalu.type==5 || mNalu.type==1)
                mNalu.frame_index+=1;

            if(host_device.key_a){
                printf("============ %d, pid=%d\n", host_device.key_a, pid);
                printf("++ get a nalu %d, size %d, pid=%d\n", mNalu.frame_index, mNalu.length, pid);
            }

            mutex_nalu.unlock();
  /*          start = pkt.data;
            do{
                naluHeadLen = getNaluHeadLen(start);
                if(naluHeadLen==0) break;

                if(mNalu.length)
                {
                    usleep(1000);
                    continue;
                }
                end = getNaluEnd(start, pkt.size-(start-pkt.data));

                mNalu.type = NaluType((*(start+naluHeadLen))&0x1f);
                if((mNalu.type==5) || (mNalu.type==1))
                {
                    mNalu.length = end - start + 1;
                    memcpy(mNalu.packet, start, mNalu.length);
                    memcpy(data, start, 10);
                }
                start = end+1;

                if((mNalu.type==8) || (mNalu.type==7) || (mNalu.type==6))
                {
                    mNalu.length = 0;
                }

            }while(end!=(pkt.data+pkt.size-1));


            naluNum = getNaluNum(data, pkt.size);
            while(1)
            {
                if(mNalu.length)
                {
                    usleep(1000);
                    continue;
                }
                else
                {
                    if(naluIndex<naluNum)
                    {
                        mNalu.length = nalu_info[naluIndex].nalu_len - nalu_info[naluIndex].nalu_head_len;
                        uint8_t *byte_type = nalu_info[naluIndex].nalu_start + nalu_info[naluIndex].nalu_head_len;
                        mNalu.type = NaluType((*byte_type)&0x1f);
                        memcpy(mNalu.packet, byte_type, mNalu.length);
                        naluIndex++;
                        printf("========22222======= %d %d %d\n", pkt.size, mNalu.length, mNalu.type);

                    }
                    else
                    {
                        naluIndex = 0;
                        break;
                    }
                }
            }
*/
        }

    }
    printf("********************** playback release start *********************\n");
    printf("isRunning=%d, mFinished=%d, seek_later=%d\n", isRunning, mFinished, seek_later);
    try{
        if(video_dec_ctx) avcodec_free_context(&video_dec_ctx);
        if(audio_dec_ctx) avcodec_free_context(&audio_dec_ctx);
        if(fmt_ctx) avformat_close_input(&fmt_ctx);
        if (video_dst_file)
            fclose(video_dst_file);
        if (audio_dst_file)
            fclose(audio_dst_file);
        printf("av_frame_free frame %p\n", &frame);
        av_frame_free(&frame);
    }
    catch (exception& e)
    {
        printf("playback release error, %s\n", e.what());
    }
    printf("###########################playback release finished###########################\n");



    if(seek_later)
    {
        start();
        isRunning = true;
    }
    else
    {
        int index = getIndexVideoList(file_url);
        video_num=video_list.size();

        printf("check current file is last, %d/%d, %s\n", index+1, video_num, file_url);
        if(index != (video_num-1) && isPlayEndFile)
        {
            isPlayEndFile = false;
            printf("play back end, to next file %s\n", video_list.at(index+1).file_name);
            setFileName((char*)video_list.at(index+1).file_name);
            start();
            isRunning = true;
            trans_file = 1;
        }
        else
        {
            isRunning = false;
            mFinished = true;
        }
    }


}

void PlayBack::start()
{
//    setFileName("bigbuckbunnynoB_480x272.h264");
    int ret=open(file_url);
    if(ret>0)
    {
        printf("open file error %d, %s\n", ret, file_url);
        return;
    }
    mIsStop = false;

    //启动新的线程实现读取视频文件
    std::thread([&](PlayBack *pointer)
    {
        pointer->run();

    }, this).detach();
}

int PlayBack::getNaluNum(uint8_t *buf, int len)
{
    int num=0;
    uint8_t* ret;
    uint8_t* tmp = buf;
//    memset(nalu_info, 0, sizeof(struct NALUINFO)*10);

    do{
        ret = getNaluInfo(tmp, len, &nalu_info[num]);

        if(ret)
        {
            tmp = tmp+nalu_info[num].nalu_len;
            len -= nalu_info[num].nalu_len;
            num++;
        }

    }while(ret);

    return num+1;
}

uint8_t* PlayBack::getNaluInfo(uint8_t *buf, int len, struct NALUINFO *nalu)
{
    nalu->nalu_head_len = getNaluHeadLen(buf);

    if(nalu->nalu_head_len == 0)
        return NULL;

    for(int i=nalu->nalu_head_len; i<len; i++)
    {
        if(((buf[i+0]==0)&&(buf[i+1]==0)&&(buf[i+2]==1)) || ((buf[i+0]==0)&&(buf[i+1]==0)&&(buf[i+2]==0)&&(buf[i+3]==1)))
        {
            nalu->nalu_start = buf;
            nalu->nalu_len = i;
            return nalu->nalu_start;
        }
    }

    nalu->nalu_start = buf;
    nalu->nalu_len = len;
    return NULL;
}

int PlayBack::getNaluHeadLen(uint8_t *buf)
{
    if((buf[0]==0)&&(buf[1]==0)&&(buf[2]==1))
    {
        return 3;
    }

    if((buf[0]==0)&&(buf[1]==0)&&(buf[2]==0)&&(buf[3]==1))
    {
        return 4;
    }

    return 0;
}

uint8_t* PlayBack::getNaluEnd(uint8_t *buf, int len)
{
    for(int i=3; i<len; i++)
    {
        if(((buf[i+0]==0)&&(buf[i+1]==0)&&(buf[i+2]==1)) || ((buf[i+0]==0)&&(buf[i+1]==0)&&(buf[i+2]==0)&&(buf[i+3]==1)))
        {
            return &buf[i]-1;
        }
    }

    return(buf+len-1);
}

int PlayBack::removeNaluSei(uint8_t *buf, int len, uint8_t *dst, int *nalu_type)
{
    bool jug = false;
    int size = 0;
    for(int i=0; i<len; i++)
    {
        if(i<len-4)
        {
            if((buf[i+0]==0)&&(buf[i+1]==0)&&(buf[i+2]==0)&&(buf[i+3]==1))
            {
                *nalu_type = buf[i+4]&0x1f;
                if((buf[i+4]&0x1f)==6)
                {
                    printf("this is sei\n");
                    jug = true;
                }
                else
                    jug = false;
            }
            else if((buf[i+0]==0)&&(buf[i+1]==0)&&(buf[i+2]==1))
            {
                *nalu_type = buf[i+3]&0x1f;
                if((buf[i+3]&0x1f)==6)
                {
                    printf("this is sei\n");
                    jug = true;
                }
                else
                    jug = false;
            }
        }

        if(!jug)
        {
            dst[size++] = buf[i];
        }
    }
    return size;
}

void PlayBack::seeks(int64_t seek_pos)
{
    int pass_num=0;
    seek_file_index = getIndexVideoBySeek(seek_pos);
    if(strcmp(file_url, video_list.at(seek_file_index).file_name)!=0)
    {
        printf("seek pos exceed, to next file %s\n", video_list.at(seek_file_index).file_name);
        seek_pos_later = seek_pos;
        if(trans_file==1)
        {
            trans_file=0;
        }
        seek_later = 1;
        setFileName((char*)video_list.at(seek_file_index).file_name);
        return;
    }


    AVRational aVRational = {1, AV_TIME_BASE};
    int64_t seek_target = (seek_pos+time_stamp_start);
    printf("time_stamp_start=%ld\n",time_stamp_start);
    printf("AV_TIME_BASE = %ld/%ld\n", aVRational.num,aVRational.den);
    printf("stream timebase = %ld/%ld\n", fmt_ctx->streams[video_stream_idx]->time_base.num,fmt_ctx->streams[video_stream_idx]->time_base.den);
//    seek_target = av_rescale_q(seek_target, fmt_ctx->streams[video_stream_idx]->time_base, aVRational);

    seek_target = (seek_pos+time_stamp_start)*90000;
    printf("seek target is %lld\n", seek_target);
    int ret = av_seek_frame(fmt_ctx, 0, seek_target, AVSEEK_FLAG_BACKWARD);
    if(ret < 0)
    {
        printf("seek failed, %d\n", ret);
    }
    else
    {
        printf("seek yes, %d\n", ret);
        mNalu.frame_index=seek_pos*25;
    }
}

void PlayBack::seek_late(int64_t seek_pos)
{
        AVRational aVRational = {1, AV_TIME_BASE};
        int64_t seek_target = (seek_pos+time_stamp_start);
        printf("time_stamp_start=%ld\n",time_stamp_start);
        printf("AV_TIME_BASE = %ld/%ld\n", aVRational.num,aVRational.den);
        printf("stream timebase = %ld/%ld\n", fmt_ctx->streams[video_stream_idx]->time_base.num,fmt_ctx->streams[video_stream_idx]->time_base.den);
    //    seek_target = av_rescale_q(seek_target, fmt_ctx->streams[video_stream_idx]->time_base, aVRational);

        seek_target = (seek_pos+time_stamp_start)*90000;
        printf("seek target is %lld\n", seek_target);
        int ret = av_seek_frame(fmt_ctx, 0, seek_target, AVSEEK_FLAG_BACKWARD);
        if(ret < 0)
        {
            printf("seek failed, %d\n", ret);
        }
        else
        {
            printf("seek yes, %d\n", ret);
            mNalu.frame_index=seek_pos*25;
        }
}

void PlayBack::setVideoList(QList <t_record_info> tmp_list)
{
    printf("setVideoList 00000000 \n");
    printf("0000000 %d\n", tmp_list.size());
    foreach (t_record_info info, tmp_list)
    {
        printf("%s\n", info.file_name);
        video_list.push_back(info);
        printf("%lld \n", info.file_size);
    }

    printf("11111111111111 \n");

}

int PlayBack::getIndexVideoList(char *name)
{
    video_num=video_list.size();
    for(int i=0;i<video_num;i++)
    {
        if(strcmp(video_list.at(i).file_name, name)==0)
            return i;
    }
    return -1;
}

int PlayBack::getIndexVideoBySeek(int num)
{
    printf("1111111111111111 seek %d\n", num);
    int base_time = video_list.at(0).start_time;
    video_num=video_list.size();
    for(int i=0; i<video_num; i++)
    {
        if((base_time+num)>=video_list.at(i).start_time && (base_time+num)<=video_list.at(i).stop_time)
        {
            printf("11111111111111 seek next file %s\n", video_list.at(i).file_name);
            return i;
        }
    }
    return -1;
}

int PlayBack::getRecordInfor(char *url, int64_t* duration, int64_t* offtime)
{
    char buf[1024];
    printf("open playback file %s\n", url);
    int ret = 0;

    if (ret=avformat_open_input(&fmt_ctx, url, NULL, NULL) < 0) {
        fprintf(stderr, "Could not open source file %s\n", src_filename);
        av_strerror(ret, buf, 1024);
        printf("Couldn't open file %s: %d(%s)", url, ret, buf);
        return 1;
    }

    printf("avformat_open_input success, ret=%d, %p\n", ret, &fmt_ctx);

    if (avformat_find_stream_info(fmt_ctx, NULL) < 0) {
        printf("Could not find stream information\n");
        return 1;
    }

    *duration = fmt_ctx->duration;
    *offtime = fmt_ctx->start_time;
    //av_dump_format(fmt_ctx, 0, src_filename, 0);

    avformat_close_input(&fmt_ctx);
}
