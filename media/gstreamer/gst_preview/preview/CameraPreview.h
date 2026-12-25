#ifndef CameraPreview_H
#define CameraPreview_H

#include <gst/gst.h>
#include <config/util.h>
#include <pthread.h>
#define PIPELINE_NUM 5

class MainGui;

class CameraPreview //: public QThread
{
    //Q_OBJECT
public:
    CameraPreview();

    ~CameraPreview();

    bool init();                 //初始化
    void freeGstreamer();
    void refreshSingleDisplay();
    void refreshGroupDisplay();
    void setFrameSize();
    void getPipelineState();
    void resetPipelineState();
    void setShowArea(int w, int h);
    pthread_t pid;
    void start();
    void setPlayChannel(char mode, char side, char ipc_01, char ipc_02, char ipc_03, char ipc_04);
    void setPlayChannel(tagFrame &frame_new);
    void closePipeline();
    void initSendFrame();

    GstState pipeline_state_before[PIPELINE_NUM];
    GstState pipeline_state_after[PIPELINE_NUM];
    tagFrame frame_current;

//signals:
//    void currentIndex(int index);
//public slots:
    void slotCheckPipelineState();

private:


protected:
//    void run(void* parent);
//    void run1();

private:
    int window_w;
    int window_h;
    int show_w;
    int show_h;
    GstElement *pipeline1=NULL;
    GstElement *pipeline2=NULL;
    GstElement *pipeline3=NULL;
    GstElement *pipeline4=NULL;

    GstElement *pipeline5=NULL;
    GstElement *pipeline6=NULL;
    GstElement *pipeline7=NULL;
    GstElement *pipeline8=NULL;

    GstElement *rtspsrc1=NULL;
    GstElement *rtspsrc2=NULL;
    GstElement *rtspsrc3=NULL;
    GstElement *rtspsrc4=NULL;

    GstElement *rtspsrc5=NULL;
    GstElement *rtspsrc6=NULL;
    GstElement *rtspsrc7=NULL;
    GstElement *rtspsrc8=NULL;

    GstElement *rtph264depay1=NULL;
    GstElement *rtph264depay2=NULL;
    GstElement *rtph264depay3=NULL;
    GstElement *rtph264depay4=NULL;

    GstElement *rtph264depay5=NULL;
    GstElement *rtph264depay6=NULL;
    GstElement *rtph264depay7=NULL;
    GstElement *rtph264depay8=NULL;

    GstElement *vpudec1=NULL;
    GstElement *vpudec2=NULL;
    GstElement *vpudec3=NULL;
    GstElement *vpudec4=NULL;

    GstElement *vpudec5=NULL;
    GstElement *vpudec6=NULL;
    GstElement *vpudec7=NULL;
    GstElement *vpudec8=NULL;

    GstElement *overlaysink1=NULL;
    GstElement *overlaysink2=NULL;
    GstElement *overlaysink3=NULL;
    GstElement *overlaysink4=NULL;

    GstElement *overlaysink5=NULL;
    GstElement *overlaysink6=NULL;
    GstElement *overlaysink7=NULL;
    GstElement *overlaysink8=NULL;
};

#endif // CameraPreview_H
