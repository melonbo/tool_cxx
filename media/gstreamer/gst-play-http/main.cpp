#include <iostream>
#include <gst/gst.h>
#include "playHttpStreams.h"
using namespace std;

int main(int argc, char *argv[])
{
    if(argc != 2)
        return 0;
    else
        printf("app input param num %d, %s\n", argc, argv[1]);

    gst_init (&argc, &argv);
    PlayHttpStreams* meida = new PlayHttpStreams();
    meida->setAspect(800, 600);

    if(meida->init())
    {
        meida->setGeometry(0,0,800,600);
        meida->setUrl(argv[1]);
//        gst_debug_set_default_threshold(GST_LEVEL_INFO);
    }

    meida->run();

    cout << "app stop ..." <<endl;

    return 0;
}
