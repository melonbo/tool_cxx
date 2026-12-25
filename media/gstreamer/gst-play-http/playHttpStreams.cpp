#include "playHttpStreams.h"
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <math.h>
#include <string.h>
#include <malloc.h>
#include <gst/gst.h>
#include <thread>
#include <linux/mxcfb.h>

static void setVideoAlphaAndColorkey()
{
    struct mxcfb_gbl_alpha gbl_alpha;
    struct mxcfb_color_key key;
    int ret;

    int fd;
    if ((fd = ::open("/dev/fb1", O_RDWR, 0)) < 0)
    {
        g_printerr("open /dev/fb1 error");
    }

    gbl_alpha.enable = 1;
    gbl_alpha.alpha = 255; // BG opaque
    ret = ioctl(fd, MXCFB_SET_GBL_ALPHA, &gbl_alpha);
    if (ret)
    {
        g_printerr("set Global Alpha error");
    }

    key.enable = 1;
    key.color_key = 0x00000000; // Black
    ret = ioctl(fd, MXCFB_SET_CLR_KEY, &key);
    if (ret)
    {
        g_printerr("set Color key error");
    }
    if(fd>0)
    {
        close(fd);
    }
}

/* Send seek event to change rate */
static void send_seek_event (CustomData * data)
{
  gint64 position;
  GstEvent *seek_event;
    printf("send seek event ...............\n");
  /* Obtain the current position, needed for the seek event */
  if (!gst_element_query_position (data->pipeline, GST_FORMAT_TIME, &position)) {
    g_printerr ("Unable to retrieve current position.\n");
    return;
  }

  /* Create the seek event */
  if (data->rate > 0) {
    seek_event =
        gst_event_new_seek (data->rate, GST_FORMAT_TIME,
        GST_SEEK_FLAG_FLUSH | GST_SEEK_FLAG_ACCURATE, GST_SEEK_TYPE_SET,
        position, GST_SEEK_TYPE_END, 0);
  } else {
    seek_event =
        gst_event_new_seek (data->rate, GST_FORMAT_TIME,
        GST_SEEK_FLAG_FLUSH | GST_SEEK_FLAG_ACCURATE, GST_SEEK_TYPE_SET, 0,
        GST_SEEK_TYPE_SET, position);
  }

  if (data->video_sink == NULL) {
    /* If we have not done so, obtain the sink through which we will send the seek events */
    g_object_get (data->pipeline, "video-sink", &data->video_sink, NULL);
  }

  /* Send the event */
  gst_element_send_event (data->video_sink, seek_event);

  g_print ("Current rate: %g\n", data->rate);
}

PlayHttpStreams::PlayHttpStreams()
{
    this->m_pipeline=NULL;
    this->m_overlaysink=NULL;
    play_error = false;
    buffer_percent = 0;
    m_current = 0;
    m_duration = 0;
    play_stat = false;
}

PlayHttpStreams::~PlayHttpStreams()
{
}


bool PlayHttpStreams::init()
{
    setAspect(16, 9);
    loop = true;

    this->m_pipeline = gst_element_factory_make ("playbin", "playbin");
    if(!this->m_pipeline)
    {
        g_printerr("gst_element_factory_make playbin error");
        goto ERR;
    }

   this->m_overlaysink = gst_element_factory_make ("overlaysink", "videosink");
   if(!this->m_overlaysink)
   {
       g_printerr("gst_element_factory_make overlaysink error");
       goto ERR;
   }

   g_object_set(this->m_pipeline, "flags", 0x11, NULL);
   g_object_set(this->m_pipeline, "video-sink", this->m_overlaysink, NULL);
   g_object_set(this->m_pipeline , "delay", 1000*1000, NULL);
   g_object_set(this->m_overlaysink , "sync", true, NULL);

//   g_object_set(this->m_overlaysink, "force-aspect-ratio", aspect_num, aspect_den);
//   g_object_set(this->m_overlaysink, "overlay-width", aspect_num);
//   g_object_set(this->m_overlaysink, "overlay-height", aspect_den);


   memset (&data, 0, sizeof (data));
   data.pipeline = m_pipeline;
   data.playing = TRUE;
   data.rate = 1.0;
   setVideoAlphaAndColorkey();

   return true;

ERR:
    return false;
}

GstStateChangeReturn PlayHttpStreams::stop()
{
    printf("playing stop\n");
    GstStateChangeReturn gRet;
    data.rate = 1.0;
//    loop = false;
    buffer_percent = 0;
    gRet = gst_element_set_state (m_pipeline, GST_STATE_NULL);
    printf("change pipeline state to GST_STATE_NULL return %d \n", gRet);
//    gst_object_unref(m_pipeline);
    setVideoAlphaAndColorkey();
    return gRet;
}

GstStateChangeReturn PlayHttpStreams::pause()
{
    printf("playing pause\n");
//    data.playing = false;
    return gst_element_set_state (m_pipeline, GST_STATE_PAUSED);
}

GstStateChangeReturn PlayHttpStreams::play()
{
    printf("playing start\n");
    data.playing = true;
    GstStateChangeReturn ret;
    ret = gst_element_set_state (m_pipeline, GST_STATE_PLAYING);
    return ret;

}

void PlayHttpStreams::setGeometry(int x, int y, int w, int h)
{
    g_object_set (this->m_overlaysink, "overlay-left", x, "overlay-top", y, "overlay-width", w, "overlay-height", h, NULL);
}

void PlayHttpStreams::setUrl(std::string url)
{
    m_url = url;
    g_object_set(this->m_pipeline, "uri", url.c_str(),NULL);
}

void PlayHttpStreams::seek(gint64 pos)
{
    printf("playing seek %lld\n", pos);
    gst_element_seek_simple (this->m_pipeline, GST_FORMAT_TIME, (GstSeekFlags)(GST_SEEK_FLAG_FLUSH) ,pos * GST_SECOND);
}

gint64 PlayHttpStreams::duration()
{
    bool ret = gst_element_query_duration (this->m_pipeline, GST_FORMAT_TIME, &m_duration);
    printf("get duration %lld, ret %d\n", m_duration, ret);
    return m_duration;
}

gint64 PlayHttpStreams::current()
{
    gst_element_query_position (this->m_pipeline, GST_FORMAT_TIME, &m_current);
    return m_current;
}

void PlayHttpStreams::run()
{
    GstState state;
    GstMessage *msg = NULL;
    GstBus *bus = gst_element_get_bus (this->m_pipeline);
    int count = 0;
    int duration_count = 0;
    GstState old_state, new_state, pending_state;
    GstState old_state_last, new_state_last, pending_state_last;
    start_pthread();

    while(this->loop)
    {
        gst_element_get_state(this->m_pipeline, &state, NULL, 100*GST_MSECOND);
        msg = NULL;
        //printf("play http stream pipeline state is %d, %s\n", state, this->m_url.toLatin1().data());
        msg = gst_bus_timed_pop_filtered (bus, 100*GST_MSECOND,(GstMessageType)(GST_MESSAGE_ERROR | GST_MESSAGE_STATE_CHANGED | GST_MESSAGE_TAG | GST_MESSAGE_EOS | GST_MESSAGE_INFO | GST_MESSAGE_ANY));
//        setVideoAlphaAndColorkey();
//        if(this->m_duration < 10000000000)
//        {
//            this->m_duration = this->duration();
//            duration_count += 1;
//            if(duration_count > 100)
//            {
//                duration_count = 0;
////                slot_gst_replay();
//            }
//        }

        this->m_current  = this->current();

        if (msg != NULL)
          {
            switch (GST_MESSAGE_TYPE (msg))
            {
                case GST_MESSAGE_INFO:
                {
                    GError *err;
                    gchar *debug_info;
                    gst_message_parse_info(msg, &err, &debug_info);
                    printf("play http stream pipeline infor %s\n", debug_info);
                    break;
                }
                case GST_MESSAGE_ERROR:
                {
                  GError *err;
                  gchar *debug_info;
                  gst_message_parse_error (msg, &err, &debug_info);
                  printf("play http stream pipeline error : %s\n", debug_info);
                  g_clear_error (&err);
                  g_free (debug_info);
                }
                case GST_MESSAGE_STATE_CHANGED:
                {
                    gst_message_parse_state_changed (msg, &old_state, &new_state, &pending_state);
                    if(new_state==4)
                        play_stat = true;
                    //printf("play http stream pipeline state change, old_state %d, new_state %d, pending_state %d ...\n", old_state, new_state, pending_state);

                    if(old_state!=old_state_last || new_state!=new_state_last || pending_state!=pending_state_last)
                    {
                        old_state_last = old_state;
                        new_state_last = new_state;
                        pending_state_last = pending_state;
                        printf("play http stream pipeline state change, old_state %d, new_state %d, pending_state %d ...\n", old_state, new_state, pending_state);
                    }

                    if((old_state==3) && (new_state==3) && (pending_state==3))
                    {
                        count++;
                        printf("play http stream pipeline state not change, count=%d\n", count);
                        if(count==100)
                        {
                            //this->play_error = true;
                        }
                    }
                    else
                    {
                        count = 0;
                        this->play_error = false;
                    }
                    break;
                }
                case GST_MESSAGE_TAG:
                {
                    GstTagList *tags = NULL;
                    gst_message_parse_tag(msg, &tags);
                    gchar *album= NULL;
                    if (gst_tag_list_get_string(tags, GST_TAG_ALBUM, &album))
                    {
                        printf("play http stream pipeline album : %s\n", album);
                        g_free(album);
                    }
                    gst_tag_list_unref(tags);
                    break;
                }
                case GST_MESSAGE_BUFFERING:
                {
                    gst_message_parse_buffering(msg, &buffer_percent);

                    if(buffer_percent == 100)
                        gst_element_set_state (this->data.pipeline, GST_STATE_PLAYING);
                    else
                        gst_element_set_state (this->data.pipeline, GST_STATE_PAUSED);

//                    printf("play http stream pipeline buffering percent %d\n", buffer_percent);
                    break;
                }
                case GST_MESSAGE_EOS:
                {
                    this->data.rate = 1.0;
                    //this->loop = false;
                    printf("GST_MESSAGE_EOS\n");
                    break;
                }
                case GST_MESSAGE_RESET_TIME:
                {
                    GstClockTime running_time;
                    gst_message_parse_reset_time(msg, &running_time);
                    printf("play http stream pipeline reset time %llu\n", (unsigned long long)running_time);
                    break;
                }
                case GST_MESSAGE_DURATION_CHANGED:
                {
                GstFormat format;
                gint64 duration;
                gst_message_parse_duration(msg, &format, &duration);
                g_print("Stream duration changed: %" GST_TIME_FORMAT "\n", GST_TIME_ARGS(duration));

                // 获取视频和音频流的 pad
//                GstPad *video_pad = gst_element_get_static_pad(m_pipeline, "video_0");
//                GstPad *audio_pad = gst_element_get_static_pad(m_pipeline, "audio_0");

//                if (gst_pad_query_duration(video_pad, format, &duration)) {
//                    g_print("video duration: %" GST_TIME_FORMAT "\n", GST_TIME_ARGS(duration));
//                } else {
//                    g_print("Failed to get video duration.\n");
//                }

//                if (gst_pad_query_duration(audio_pad, format, &duration)) {
//                    g_print("audio duration: %" GST_TIME_FORMAT "\n", GST_TIME_ARGS(duration));
//                } else {
//                    g_print("Failed to get audio duration.\n");
//                }

                    duration_changed_num += 1;
                    printf("GST_MESSAGE_DURATION_CHANGED\n");
                    gst_element_query_duration (this->m_pipeline, GST_FORMAT_TIME, &m_duration);
                    printf("gst duration is %lld, %llds\n", m_duration, (int)(m_duration/GST_SECOND));

                    if(duration_changed_num > 10)
                    {
                        duration_changed_num = 0;
                        slot_gst_replay();
                    }
                    break;
                }
                default:
                {
                    printf("gst unknow signal %d\n", GST_MESSAGE_TYPE (msg));
                    break;
                }
            }
            //printf("play http stream pipeline state is %d, message type is %d\n", state, GST_MESSAGE_TYPE(msg));
            gst_message_unref (msg);
          }
    }
    printf("play back loop quit ... \n");
    //gst_object_unref(bus);
}


void PlayHttpStreams::start_pthread()
{
    std::thread([&]{start_pipeline();}).detach();
}

void PlayHttpStreams::speedUp()
{
    data.rate +=0.25;
    send_seek_event (&data);
    setVideoAlphaAndColorkey();
}

void PlayHttpStreams::speedDown()
{
    data.rate -=0.25;
    send_seek_event (&data);
    setVideoAlphaAndColorkey();
}

void PlayHttpStreams::speedReset()
{
    data.rate = 1.0;
}

void PlayHttpStreams::setAspect(int num, int den)
{
    aspect_num = num;
    aspect_den = den;
}

void PlayHttpStreams::stopLoop()
{
    loop = false;
    printf("stop loop \n");
}

gdouble PlayHttpStreams::getSpeed()
{
    return data.rate;
}

void PlayHttpStreams::start_pipeline()
{
    GstStateChangeReturn gRet;
    gRet = gst_element_set_state (data.pipeline, GST_STATE_PLAYING);

    if (gRet == GST_STATE_CHANGE_FAILURE) {
      g_printerr ("Unable to set the pipeline to the playing state.\n");
      gst_object_unref (data.pipeline);
      return -1;
    }

    data.loop = g_main_loop_new (NULL, FALSE);
    g_main_loop_run (data.loop);
    gst_object_unref(m_overlaysink);

    /* Free resources */
    g_main_loop_unref (data.loop);
    gRet = gst_element_set_state (data.pipeline, GST_STATE_NULL);

    if (data.video_sink != NULL)
      gst_object_unref (data.video_sink);

    gst_object_unref (data.pipeline);
}

void PlayHttpStreams::slot_play()
{
    play();
}

void PlayHttpStreams::slot_pause()
{
    pause();
}

void PlayHttpStreams::slot_exit()
{
    stopLoop();
    g_main_loop_quit(data.loop);
}

void PlayHttpStreams::slot_seek(gint64 pos)
{
    seek(pos);
}

void PlayHttpStreams::slot_speed_up()
{
    speedUp();
}

void PlayHttpStreams::slot_speed_down()
{
    speedDown();
}

void PlayHttpStreams::slot_gst_replay()
{
    m_duration = 0;
    stop();
    play();
}
