/****************************************************************************
** Meta object code from reading C++ file 'FtpDownloader.h'
**
** Created by: The Qt Meta Object Compiler version 67 (Qt 5.12.0)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../FtpDownloader.h"
#include <QtCore/qbytearray.h>
#include <QtCore/qmetatype.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'FtpDownloader.h' doesn't include <QObject>."
#elif Q_MOC_OUTPUT_REVISION != 67
#error "This file was generated using the moc from 5.12.0. It"
#error "cannot be used with the include files from this version of Qt."
#error "(The moc has changed too much.)"
#endif

QT_BEGIN_MOC_NAMESPACE
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
struct qt_meta_stringdata_FtpDownloader_t {
    QByteArrayData data[11];
    char stringdata0[113];
};
#define QT_MOC_LITERAL(idx, ofs, len) \
    Q_STATIC_BYTE_ARRAY_DATA_HEADER_INITIALIZER_WITH_OFFSET(len, \
    qptrdiff(offsetof(qt_meta_stringdata_FtpDownloader_t, stringdata0) + ofs \
        - idx * sizeof(QByteArrayData)) \
    )
static const qt_meta_stringdata_FtpDownloader_t qt_meta_stringdata_FtpDownloader = {
    {
QT_MOC_LITERAL(0, 0, 13), // "FtpDownloader"
QT_MOC_LITERAL(1, 14, 6), // "sigLog"
QT_MOC_LITERAL(2, 21, 0), // ""
QT_MOC_LITERAL(3, 22, 3), // "log"
QT_MOC_LITERAL(4, 26, 19), // "sigDownloadProgress"
QT_MOC_LITERAL(5, 46, 2), // "ip"
QT_MOC_LITERAL(6, 49, 8), // "progress"
QT_MOC_LITERAL(7, 58, 19), // "sigDownloadFinished"
QT_MOC_LITERAL(8, 78, 7), // "success"
QT_MOC_LITERAL(9, 86, 17), // "sigFileDownloaded"
QT_MOC_LITERAL(10, 104, 8) // "filePath"

    },
    "FtpDownloader\0sigLog\0\0log\0sigDownloadProgress\0"
    "ip\0progress\0sigDownloadFinished\0success\0"
    "sigFileDownloaded\0filePath"
};
#undef QT_MOC_LITERAL

static const uint qt_meta_data_FtpDownloader[] = {

 // content:
       8,       // revision
       0,       // classname
       0,    0, // classinfo
       4,   14, // methods
       0,    0, // properties
       0,    0, // enums/sets
       0,    0, // constructors
       0,       // flags
       4,       // signalCount

 // signals: name, argc, parameters, tag, flags
       1,    1,   34,    2, 0x06 /* Public */,
       4,    2,   37,    2, 0x06 /* Public */,
       7,    2,   42,    2, 0x06 /* Public */,
       9,    2,   47,    2, 0x06 /* Public */,

 // signals: parameters
    QMetaType::Void, QMetaType::QString,    3,
    QMetaType::Void, QMetaType::QString, QMetaType::Int,    5,    6,
    QMetaType::Void, QMetaType::QString, QMetaType::Bool,    5,    8,
    QMetaType::Void, QMetaType::QString, QMetaType::QString,    5,   10,

       0        // eod
};

void FtpDownloader::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    if (_c == QMetaObject::InvokeMetaMethod) {
        FtpDownloader *_t = static_cast<FtpDownloader *>(_o);
        Q_UNUSED(_t)
        switch (_id) {
        case 0: _t->sigLog((*reinterpret_cast< QString(*)>(_a[1]))); break;
        case 1: _t->sigDownloadProgress((*reinterpret_cast< QString(*)>(_a[1])),(*reinterpret_cast< int(*)>(_a[2]))); break;
        case 2: _t->sigDownloadFinished((*reinterpret_cast< QString(*)>(_a[1])),(*reinterpret_cast< bool(*)>(_a[2]))); break;
        case 3: _t->sigFileDownloaded((*reinterpret_cast< QString(*)>(_a[1])),(*reinterpret_cast< QString(*)>(_a[2]))); break;
        default: ;
        }
    } else if (_c == QMetaObject::IndexOfMethod) {
        int *result = reinterpret_cast<int *>(_a[0]);
        {
            using _t = void (FtpDownloader::*)(QString );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&FtpDownloader::sigLog)) {
                *result = 0;
                return;
            }
        }
        {
            using _t = void (FtpDownloader::*)(QString , int );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&FtpDownloader::sigDownloadProgress)) {
                *result = 1;
                return;
            }
        }
        {
            using _t = void (FtpDownloader::*)(QString , bool );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&FtpDownloader::sigDownloadFinished)) {
                *result = 2;
                return;
            }
        }
        {
            using _t = void (FtpDownloader::*)(QString , QString );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&FtpDownloader::sigFileDownloaded)) {
                *result = 3;
                return;
            }
        }
    }
}

QT_INIT_METAOBJECT const QMetaObject FtpDownloader::staticMetaObject = { {
    &QThread::staticMetaObject,
    qt_meta_stringdata_FtpDownloader.data,
    qt_meta_data_FtpDownloader,
    qt_static_metacall,
    nullptr,
    nullptr
} };


const QMetaObject *FtpDownloader::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *FtpDownloader::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_meta_stringdata_FtpDownloader.stringdata0))
        return static_cast<void*>(this);
    return QThread::qt_metacast(_clname);
}

int FtpDownloader::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QThread::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 4)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 4;
    } else if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 4)
            *reinterpret_cast<int*>(_a[0]) = -1;
        _id -= 4;
    }
    return _id;
}

// SIGNAL 0
void FtpDownloader::sigLog(QString _t1)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 0, _a);
}

// SIGNAL 1
void FtpDownloader::sigDownloadProgress(QString _t1, int _t2)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)), const_cast<void*>(reinterpret_cast<const void*>(&_t2)) };
    QMetaObject::activate(this, &staticMetaObject, 1, _a);
}

// SIGNAL 2
void FtpDownloader::sigDownloadFinished(QString _t1, bool _t2)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)), const_cast<void*>(reinterpret_cast<const void*>(&_t2)) };
    QMetaObject::activate(this, &staticMetaObject, 2, _a);
}

// SIGNAL 3
void FtpDownloader::sigFileDownloaded(QString _t1, QString _t2)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)), const_cast<void*>(reinterpret_cast<const void*>(&_t2)) };
    QMetaObject::activate(this, &staticMetaObject, 3, _a);
}
QT_WARNING_POP
QT_END_MOC_NAMESPACE
