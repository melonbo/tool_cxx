#ifndef PLAYHTTPSTREAMS_H
#define PLAYHTTPSTREAMS_H
#include <gst/gst.h>
#include <thread>

typedef struct _CustomData
{
  GstElement *pipeline;
  GstElement *video_sink;
  GMainLoop *loop;

  gboolean playing;             /* Playing or Paused */
  gdouble rate;                 /* Current playback rate (can be negative) */
} CustomData;


class PlayHttpStreams
{
public:
    PlayHttpStreams();
    ~PlayHttpStreams();

    bool init();
    void stopLoop();

    GstStateChangeReturn stop();
    GstStateChangeReturn pause();
    GstStateChangeReturn play();
    void speedUp();
    void speedDown();
    void speedReset();
    gdouble getSpeed();

    void setGeometry(int x, int y, int w, int h);
    void setUrl(std::string url);
    void seek(gint64 pos);
    gint64 duration();
    gint64 current();
    void setAspect(int num, int den);
    void start_pthread();
    void start_pipeline();
    void run();

private:
    int aspect_num;
    int aspect_den;
    int duration_changed_num = 0;

public:
    CustomData data;
    GstElement *m_pipeline;
    GstElement *m_overlaysink;
    std::string m_url;
    gint64 m_duration;
    gint64 m_current;
    gint64 m_seek;
    bool loop;
    bool play_error;
    int buffer_percent;
    bool play_stat;

public :
    void slot_play();
    void slot_pause();
    void slot_exit();
    void slot_seek(gint64 pos);
    void slot_speed_up();
    void slot_speed_down();
    void slot_gst_replay();


    void sig_gst_stat(GstState stat);
    void sig_gst_buffer_percent(gint percent);
    void sig_gst_current(gint64 current);
    void sig_gst_duration(gint64 duration);
    void sig_gst_end();
    void sig_gst_replay();
};

#endif // PLAYHTTPSTREAMS_H
