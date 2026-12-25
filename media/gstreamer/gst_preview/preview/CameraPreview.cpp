#include "CameraPreview.h"
#include <gst/gst.h>
#include <iostream>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <linux/mxcfb.h>
#include <sys/mman.h>
#include <math.h>
#include <string.h>
#include <malloc.h>
#include <thread>
#include "config/util.h"
#include <cairo.h>
#include <cairo-gobject.h>

extern struct tagHostDevice HostDevice;
extern struct tagPreviewProto previewFrame;
using namespace std;
int num[PIPELINE_NUM] = {0,1,2,3,4};

int frame_pos[5][4] = {
    {0, 0, 620, 500},
    {0, 0, 310, 250},
    {310, 0, 310, 250},
    {0, 250, 310, 250},
    {310, 250, 310, 250}
};

int displayMode = 4;                //界面显示模式，1：单画面 4：四画面 0：停止画面显示
int displayModeOld = 4;             //界面显示切换前状态，1：单画面 4：四画面 0：停止画面显示


GstCustomData pipeline[PIPELINE_NUM];
double line_width[PIPELINE_NUM] = {0};
int pipe_group = 0;     //4个pipeline为一组，分为两组，交替使用显示画面

CameraPreview* pthis;

void setVideoAlphaAndColorkey()
{
    struct mxcfb_gbl_alpha gbl_alpha;
    struct mxcfb_color_key key;
    int ret;

    int fd;
    if ((fd = ::open("/dev/fb1", O_RDWR, 0)) < 0)
    {
        printf("open /dev/fb1 error\n");
    }

    gbl_alpha.enable = 1;
    gbl_alpha.alpha = 255; // BG opaque
    ret = ioctl(fd, MXCFB_SET_GBL_ALPHA, &gbl_alpha);
    if (ret)
    {
        printf("set Global Alpha error \n");
    }

    key.enable = 1;
    key.color_key = 0x00000000; // Black
    ret = ioctl(fd, MXCFB_SET_CLR_KEY, &key);
    if (ret)
    {
        printf("set Color key error\n");
    }
    if(fd>0)
    {
        close(fd);
    }
}


static void pad_added_handler(GstElement *src, GstPad *new_pad, void *data)
{
    GstPad *sink_pad = NULL;
    GstCaps *new_pad_caps = NULL;
    GstPadLinkReturn ret;
    GstStructure *new_pad_struct = NULL;
    const gchar *new_pad_type = NULL;


    int index = *((int*)data);
    g_print ("index is %d\n", index);
    g_print ("Received new pad '%s' from '%s':\n", GST_PAD_NAME (new_pad), GST_ELEMENT_NAME (src));

    sink_pad = gst_element_get_static_pad (pipeline[index].g_rtph264depay, "sink");

    if(!sink_pad)
    {
        g_print ("sink_pad is null. \n");
        return;
    }


    /* If our converter is already linked, we have nothing to do here */
    if (gst_pad_is_linked (sink_pad))
    {
      g_print ("%s We are already linked. Ignoring.\n", GST_ELEMENT_NAME (src));
      goto exit;
    }

    /* Check the new pad's type */
    new_pad_caps = gst_pad_get_current_caps (new_pad);
    new_pad_struct = gst_caps_get_structure (new_pad_caps, 0);
    new_pad_type = gst_structure_get_name (new_pad_struct);
  //  if (!g_str_has_prefix (new_pad_type, "audio/x-raw")) {
  //    g_print ("It has type '%s' which is not raw audio. Ignoring.\n", new_pad_type);
  //    goto exit;
  //  }
  //  if (!g_str_has_prefix (new_pad_type, "video/x-raw"))
  //  {
  //    g_print ("%s It has type '%s' which is not raw video. Ignoring.\n",GST_ELEMENT_NAME (src), new_pad_type);
  //    goto exit;
  //  }
    if (!g_str_has_prefix (new_pad_type, "application/x-rtp"))
    {
      g_print ("%s It has type '%s' which is not raw video. Ignoring.\n",GST_ELEMENT_NAME (src), new_pad_type);
      goto exit;
    }

    /* Attempt the link */
    ret = gst_pad_link (new_pad, sink_pad);
    if (GST_PAD_LINK_FAILED (ret))
    {
      g_print ("%s Type is '%s' but link failed.\n",GST_ELEMENT_NAME (src), new_pad_type);
    }
    else
    {
      g_print ("%s Link succeeded (type '%s').\n",GST_ELEMENT_NAME (src), new_pad_type);
    }

  exit:
    /* Unreference the new pad's caps, if we got them */
    if (new_pad_caps != NULL)
      gst_caps_unref (new_pad_caps);

    /* Unreference the sink pad */
    gst_object_unref (sink_pad);
}

static gboolean draw_overlay(GstElement *overlay, cairo_t *cr, guint width, guint height, gpointer user_data) {
    // 绘制边框
    int index = 0;
    if((strcmp("aspectratiocrop0", GST_ELEMENT_NAME(overlay))==0)) index = 0;
    if((strcmp("aspectratiocrop1", GST_ELEMENT_NAME(overlay))==0)) index = 1;
    if((strcmp("aspectratiocrop2", GST_ELEMENT_NAME(overlay))==0)) index = 2;
    if((strcmp("aspectratiocrop3", GST_ELEMENT_NAME(overlay))==0)) index = 3;
    if((strcmp("aspectratiocrop4", GST_ELEMENT_NAME(overlay))==0)) index = 4;

    cairo_set_source_rgb(cr, 1.0, 0.0, 0.0);  // 设置边框颜色为红色
    cairo_set_line_width(cr, line_width[index]);  // 设置边框线宽为 5 像素
    cairo_rectangle(cr, 0, 0, 704, 576);  // 绘制边框矩形
    cairo_stroke(cr);  // 绘制边框线

    return TRUE;
}

CameraPreview::CameraPreview()
{
    pthis = this;
    window_w = 1024;
    window_h = 768;
    show_w = 840;
    show_h = 640;
    frame_current.mode = 4;
    frame_current.side = 0;
}

CameraPreview::~CameraPreview()
{

}

bool CameraPreview::init()
{
    cout << "init gstreamer ... ..." << endl;
    char element_name[20];

    for(int i=0; i<PIPELINE_NUM; i++)
    {
        memset(&pipeline[i], 0, sizeof(GstCustomData));

        sprintf(element_name, "pipeline%d", i);
        pipeline[i].g_pipeline = gst_pipeline_new(element_name);

        sprintf(element_name, "rtspsrc%d", i);
        pipeline[i].g_rtspsrc = gst_element_factory_make ("rtspsrc", element_name);

        sprintf(element_name, "rtph264depay%d", i);
        pipeline[i].g_rtph264depay = gst_element_factory_make ("rtph264depay", element_name);

        sprintf(element_name, "vpudec%d", i);
        pipeline[i].g_vpudec = gst_element_factory_make ("vpudec", element_name);

        sprintf(element_name, "videoconvert%d", i);
        pipeline[i].g_videoconvert = gst_element_factory_make ("videoconvert", element_name);

        sprintf(element_name, "aspectratiocrop%d", i);
        pipeline[i].g_aspect = gst_element_factory_make("aspectratiocrop", element_name);

        sprintf(element_name, "aspectratiocrop%d", i);
        pipeline[i].g_cairooverlay = gst_element_factory_make("cairooverlay", element_name);

        sprintf(element_name, "overlaysink%d", i);
        pipeline[i].g_overlaysink = gst_element_factory_make ("overlaysink", element_name);

        if(!pipeline[i].g_pipeline || !pipeline[i].g_rtspsrc || !pipeline[i].g_rtph264depay || !pipeline[i].g_vpudec || !pipeline[i].g_videoconvert || !pipeline[i].g_aspect || !pipeline[i].g_cairooverlay || !pipeline[i].g_overlaysink)
        {
            printf("%d %d %d %d %d %d %d %d\n", pipeline[i].g_pipeline, pipeline[i].g_rtspsrc, pipeline[i].g_rtph264depay, pipeline[i].g_vpudec, pipeline[i].g_videoconvert, pipeline[i].g_aspect, pipeline[i].g_cairooverlay, pipeline[i].g_overlaysink);
            cout << "CameraPreview::init" << "make element fail index " << i << endl;
            return false;
        }

        gst_bin_add_many (GST_BIN (pipeline[i].g_pipeline), pipeline[i].g_rtspsrc, pipeline[i].g_rtph264depay, pipeline[i].g_vpudec, pipeline[i].g_videoconvert, pipeline[i].g_cairooverlay, pipeline[i].g_overlaysink, NULL);

        if (gst_element_link_many(pipeline[i].g_rtph264depay, pipeline[i].g_vpudec, pipeline[i].g_videoconvert, pipeline[i].g_cairooverlay, pipeline[i].g_overlaysink, NULL) != TRUE)
        {
          cout << "CameraPreview::init" << "link element fail index " << i << endl;
          return false;
        }

        g_object_set(pipeline[i].g_rtspsrc, "latency", 1000, NULL);
        g_object_set(pipeline[i].g_rtspsrc, "protocols", 0x00000004, NULL);
        g_object_set(pipeline[i].g_vpudec, "frame-plus", 1, NULL);
        g_object_set(pipeline[i].g_aspect, "aspect-ratio", 420, 320, NULL);
        g_object_set(pipeline[i].g_overlaysink, "force-aspect-ratio", FALSE, NULL);

        /* Connect to the pad-added signal */
        g_signal_connect (pipeline[i].g_rtspsrc, "pad-added", G_CALLBACK (pad_added_handler), &num[i]);
//        g_signal_connect(pipeline[i].g_cairooverlay, "draw", G_CALLBACK(draw_overlay), NULL);

    }
    return true;
}


void CameraPreview::setFrameSize()
{
    if(frame_current.side == 1)
    {
        frame_pos[0][0] = 0;
        frame_pos[0][1] = 0;
        frame_pos[0][2] = show_w;
        frame_pos[0][3] = show_h;

        frame_pos[1][0] = 0;
        frame_pos[1][1] = 0;
        frame_pos[1][2] = show_w/2;
        frame_pos[1][3] = show_h/2;

        frame_pos[2][0] = 0;
        frame_pos[2][1] = show_h/2;
        frame_pos[2][2] = show_w/2;
        frame_pos[2][3] = show_h/2;

        frame_pos[3][0] = show_w/2;
        frame_pos[3][1] = 0;
        frame_pos[3][2] = show_w/2;
        frame_pos[3][3] = show_h/2;

        frame_pos[4][0] = show_w/2;
        frame_pos[4][1] = show_h/2;
        frame_pos[4][2] = show_w/2;
        frame_pos[4][3] = show_h/2;
    }
    else
    {
        frame_pos[0][0] = window_w - show_w;
        frame_pos[0][1] = 0;
        frame_pos[0][2] = show_w;
        frame_pos[0][3] = show_h;

        frame_pos[1][0] = 0 + (window_w - show_w);
        frame_pos[1][1] = 0;
        frame_pos[1][2] = show_w/2;
        frame_pos[1][3] = show_h/2;

        frame_pos[2][0] = 0 + (window_w - show_w);
        frame_pos[2][1] = show_h/2;
        frame_pos[2][2] = show_w/2;
        frame_pos[2][3] = show_h/2;

        frame_pos[3][0] = show_w/2 + (window_w - show_w);
        frame_pos[3][1] = 0;
        frame_pos[3][2] = show_w/2;
        frame_pos[3][3] = show_h/2;

        frame_pos[4][0] = show_w/2 + (window_w - show_w);
        frame_pos[4][1] = show_h/2;
        frame_pos[4][2] = show_w/2;
        frame_pos[4][3] = show_h/2;
    }

    printf("frame 0 position x=%d y=%d w=%d h=%d\n", frame_pos[0][0], frame_pos[0][1], frame_pos[0][2], frame_pos[0][3]);
    printf("frame 1 position x=%d y=%d w=%d h=%d\n", frame_pos[1][0], frame_pos[1][1], frame_pos[1][2], frame_pos[1][3]);
    printf("frame 2 position x=%d y=%d w=%d h=%d\n", frame_pos[2][0], frame_pos[2][1], frame_pos[2][2], frame_pos[2][3]);
    printf("frame 3 position x=%d y=%d w=%d h=%d\n", frame_pos[3][0], frame_pos[3][1], frame_pos[3][2], frame_pos[3][3]);
    printf("frame 4 position x=%d y=%d w=%d h=%d\n", frame_pos[4][0], frame_pos[4][1], frame_pos[4][2], frame_pos[4][3]);

    g_object_set (pipeline[0].g_overlaysink, "overlay-left", frame_pos[0][0], "overlay-top", frame_pos[0][1], "overlay-width", frame_pos[0][2], "overlay-height", frame_pos[0][3], NULL);
    g_object_set (pipeline[1].g_overlaysink, "overlay-left", frame_pos[1][0], "overlay-top", frame_pos[1][1], "overlay-width", frame_pos[1][2], "overlay-height", frame_pos[1][3], NULL);
    g_object_set (pipeline[2].g_overlaysink, "overlay-left", frame_pos[2][0], "overlay-top", frame_pos[2][1], "overlay-width", frame_pos[2][2], "overlay-height", frame_pos[2][3], NULL);
    g_object_set (pipeline[3].g_overlaysink, "overlay-left", frame_pos[3][0], "overlay-top", frame_pos[3][1], "overlay-width", frame_pos[3][2], "overlay-height", frame_pos[3][3], NULL);
    g_object_set (pipeline[4].g_overlaysink, "overlay-left", frame_pos[4][0], "overlay-top", frame_pos[4][1], "overlay-width", frame_pos[4][2], "overlay-height", frame_pos[4][3], NULL);

    printf("setFrameSize end ... ... \n");
}



void CameraPreview::closePipeline()
{
    GstState state;

    for(int i=0; i<PIPELINE_NUM; i++)
    {
        gst_element_get_state(pipeline[i].g_pipeline, &state, NULL, 100*GST_MSECOND);
        gst_element_set_state(pipeline[i].g_pipeline, GST_STATE_NULL);
        printf("close pipeline %d state is %d\n", i, state);
    }
}

void CameraPreview::getPipelineState()
{
    for(int i=0; i<PIPELINE_NUM; i++)
        gst_element_get_state(pipeline[i].g_pipeline, &pipeline_state_before[i], NULL, 100*GST_MSECOND);
}

void CameraPreview::setPlayChannel(tagFrame &frame_receive)
{
    if(0 == memcmp(&frame_receive, &frame_current, sizeof(tagFrame)))
    {
        printf("play channel not change, return\n");
        return;
    }
    printf("change channel parameters\n");

    if(frame_receive.mode != frame_current.mode)
        closePipeline();

    frame_current = frame_receive;

    if(frame_current.mode == 1)
        line_width[0] = frame_current.ipc_alarm[0]?5.0:0;
    else
    {
        line_width[1] = frame_current.ipc_alarm[0]?5.0:0;
        line_width[2] = frame_current.ipc_alarm[1]?5.0:0;
        line_width[3] = frame_current.ipc_alarm[2]?5.0:0;
        line_width[4] = frame_current.ipc_alarm[3]?5.0:0;
    }
    printf("set line width %d %d %d %d %d\n", line_width[0], line_width[1], line_width[2], line_width[3], line_width[4]);

    if(frame_receive.mode == 0)
    {
        clearFramebuffer();
        printf("frame_receive.mode == 0, return\n");
        return;
    }

    setFrameSize();

    if(frame_receive.mode == 1)
    {
        gst_element_get_state(pipeline[0].g_pipeline, &pipeline_state_before[0], NULL, 100*GST_MSECOND);
        printf("pipeline %d state is %d\n", 0, pipeline_state_before[0]);
        gst_element_set_state(pipeline[0].g_pipeline, GST_STATE_NULL);
        g_object_set(pipeline[0].g_rtspsrc, "location", HostDevice.IPC[frame_current.ipc_channel[0]].uri,NULL);
        g_object_set(pipeline[0].g_rtspsrc, "latency", strcmp(HostDevice.IPC[frame_current.ipc_channel[0]].factory,"hk")==0?300:1000, NULL);
        gst_element_get_state(pipeline[0].g_pipeline, &pipeline_state_after[0], NULL, 100*GST_MSECOND);
        printf("pipeline %d state is %d\n", 0, pipeline_state_after[0]);
        gst_element_set_state(pipeline[0].g_pipeline, GST_STATE_PLAYING);
    }

    if(frame_receive.mode == 4)
    {
        for(int i=1;i<=4;i++)
        {
            gst_element_get_state(pipeline[i].g_pipeline, &pipeline_state_before[i], NULL, 100*GST_MSECOND);
            printf("pipeline %d state is %d\n", i, pipeline_state_before[i]);
            gst_element_set_state(pipeline[i].g_pipeline, GST_STATE_NULL);
            g_object_set(pipeline[i].g_rtspsrc, "location", HostDevice.IPC[frame_current.ipc_channel[i-1]].uri,NULL);
            g_object_set(pipeline[i].g_rtspsrc, "latency", strcmp(HostDevice.IPC[frame_current.ipc_channel[i-1]].factory,"hk")==0?300:1000, NULL);
            gst_element_get_state(pipeline[i].g_pipeline, &pipeline_state_after[i], NULL, 100*GST_MSECOND);
            printf("pipeline %d state is %d, uri %s\n", i, pipeline_state_after[i], HostDevice.IPC[frame_current.ipc_channel[i-1]].uri);
            gst_element_set_state(pipeline[i].g_pipeline, GST_STATE_PLAYING);
        }

    }
    printf("change channel parameters end\n");
    setVideoAlphaAndColorkey();
}

void CameraPreview::initSendFrame()
{
    getPipelineState();

    previewFrame.head = 0xff;
    previewFrame.tail = 0xfe;
    previewFrame.pipeState[0] = pipeline_state_before[0];
    previewFrame.pipeState[1] = pipeline_state_before[1];
    previewFrame.pipeState[2] = pipeline_state_before[2];
    previewFrame.pipeState[3] = pipeline_state_before[3];
    previewFrame.pipeState[4] = pipeline_state_before[4];
    previewFrame.ipc[0] = frame_current.ipc_channel[0];
    previewFrame.ipc[1] = frame_current.ipc_channel[1];
    previewFrame.ipc[2] = frame_current.ipc_channel[2];
    previewFrame.ipc[3] = frame_current.ipc_channel[3];
}
