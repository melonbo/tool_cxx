/****************************************************************************
** Meta object code from reading C++ file 'videoplayer.h'
**
** Created: Wed May 22 18:44:11 2013
**      by: The Qt Meta Object Compiler version 59 (Qt 4.4.3)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "videoplayer.h"
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'videoplayer.h' doesn't include <QObject>."
#elif Q_MOC_OUTPUT_REVISION != 59
#error "This file was generated using the moc from 4.4.3. It"
#error "cannot be used with the include files from this version of Qt."
#error "(The moc has changed too much.)"
#endif

QT_BEGIN_MOC_NAMESPACE
static const uint qt_meta_data_DecodeVideo[] = {

 // content:
       1,       // revision
       0,       // classname
       0,    0, // classinfo
       1,   10, // methods
       0,    0, // properties
       0,    0, // enums/sets

 // signals: signature, parameters, type, tag, flags
      13,   12,   12,   12, 0x05,

       0        // eod
};

static const char qt_meta_stringdata_DecodeVideo[] = {
    "DecodeVideo\0\0readOneFrame(QImage)\0"
};

const QMetaObject DecodeVideo::staticMetaObject = {
    { &QThread::staticMetaObject, qt_meta_stringdata_DecodeVideo,
      qt_meta_data_DecodeVideo, 0 }
};

const QMetaObject *DecodeVideo::metaObject() const
{
    return &staticMetaObject;
}

void *DecodeVideo::qt_metacast(const char *_clname)
{
    if (!_clname) return 0;
    if (!strcmp(_clname, qt_meta_stringdata_DecodeVideo))
        return static_cast<void*>(const_cast< DecodeVideo*>(this));
    return QThread::qt_metacast(_clname);
}

int DecodeVideo::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QThread::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: readOneFrame((*reinterpret_cast< QImage(*)>(_a[1]))); break;
        }
        _id -= 1;
    }
    return _id;
}

// SIGNAL 0
void DecodeVideo::readOneFrame(QImage _t1)
{
    void *_a[] = { 0, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 0, _a);
}
static const uint qt_meta_data_VideoPlayer[] = {

 // content:
       1,       // revision
       0,       // classname
       0,    0, // classinfo
       5,   10, // methods
       0,    0, // properties
       0,    0, // enums/sets

 // signals: signature, parameters, type, tag, flags
      25,   13,   12,   12, 0x05,
      42,   12,   12,   12, 0x05,
      53,   12,   12,   12, 0x05,
      86,   12,   12,   12, 0x05,

 // slots: signature, parameters, type, tag, flags
     107,   12,   12,   12, 0x08,

       0        // eod
};

static const char qt_meta_stringdata_VideoPlayer[] = {
    "VideoPlayer\0\0currentTime\0updateTime(long)\0"
    "finished()\0stateChanged(VideoPlayer::State)\0"
    "readOneFrame(QImage)\0readPacket()\0"
};

const QMetaObject VideoPlayer::staticMetaObject = {
    { &QThread::staticMetaObject, qt_meta_stringdata_VideoPlayer,
      qt_meta_data_VideoPlayer, 0 }
};

const QMetaObject *VideoPlayer::metaObject() const
{
    return &staticMetaObject;
}

void *VideoPlayer::qt_metacast(const char *_clname)
{
    if (!_clname) return 0;
    if (!strcmp(_clname, qt_meta_stringdata_VideoPlayer))
        return static_cast<void*>(const_cast< VideoPlayer*>(this));
    return QThread::qt_metacast(_clname);
}

int VideoPlayer::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QThread::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: updateTime((*reinterpret_cast< long(*)>(_a[1]))); break;
        case 1: finished(); break;
        case 2: stateChanged((*reinterpret_cast< VideoPlayer::State(*)>(_a[1]))); break;
        case 3: readOneFrame((*reinterpret_cast< QImage(*)>(_a[1]))); break;
        case 4: readPacket(); break;
        }
        _id -= 5;
    }
    return _id;
}

// SIGNAL 0
void VideoPlayer::updateTime(long _t1)
{
    void *_a[] = { 0, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 0, _a);
}

// SIGNAL 1
void VideoPlayer::finished()
{
    QMetaObject::activate(this, &staticMetaObject, 1, 0);
}

// SIGNAL 2
void VideoPlayer::stateChanged(VideoPlayer::State _t1)
{
    void *_a[] = { 0, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 2, _a);
}

// SIGNAL 3
void VideoPlayer::readOneFrame(QImage _t1)
{
    void *_a[] = { 0, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 3, _a);
}
QT_END_MOC_NAMESPACE
