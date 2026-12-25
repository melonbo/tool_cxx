#include "ChannelTreeWidgetItem.h"

ChannelTreeWidgetItem::ChannelTreeWidgetItem(QObject *parent)
{
    mChannelNode = nullptr;

}

ChannelTreeWidgetItem::~ChannelTreeWidgetItem()
{
    mChannelNode->setEventHandle(nullptr);
}

void ChannelTreeWidgetItem::setChannelNode(const VideoChannel* node)
{
    mChannelNode = (VideoChannel*)node;
}
