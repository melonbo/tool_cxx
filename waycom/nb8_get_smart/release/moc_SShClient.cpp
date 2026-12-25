/****************************************************************************
** Meta object code from reading C++ file 'SShClient.h'
**
** Created by: The Qt Meta Object Compiler version 67 (Qt 5.12.0)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../SShClient.h"
#include <QtCore/qbytearray.h>
#include <QtCore/qmetatype.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'SShClient.h' doesn't include <QObject>."
#elif Q_MOC_OUTPUT_REVISION != 67
#error "This file was generated using the moc from 5.12.0. It"
#error "cannot be used with the include files from this version of Qt."
#error "(The moc has changed too much.)"
#endif

QT_BEGIN_MOC_NAMESPACE
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
struct qt_meta_stringdata_SshClient_t {
    QByteArrayData data[50];
    char stringdata0[627];
};
#define QT_MOC_LITERAL(idx, ofs, len) \
    Q_STATIC_BYTE_ARRAY_DATA_HEADER_INITIALIZER_WITH_OFFSET(len, \
    qptrdiff(offsetof(qt_meta_stringdata_SshClient_t, stringdata0) + ofs \
        - idx * sizeof(QByteArrayData)) \
    )
static const qt_meta_stringdata_SshClient_t qt_meta_stringdata_SshClient = {
    {
QT_MOC_LITERAL(0, 0, 9), // "SshClient"
QT_MOC_LITERAL(1, 10, 9), // "connected"
QT_MOC_LITERAL(2, 20, 0), // ""
QT_MOC_LITERAL(3, 21, 12), // "disconnected"
QT_MOC_LITERAL(4, 34, 15), // "connectionError"
QT_MOC_LITERAL(5, 50, 14), // "QSsh::SshError"
QT_MOC_LITERAL(6, 65, 5), // "error"
QT_MOC_LITERAL(7, 71, 15), // "sftpInitialized"
QT_MOC_LITERAL(8, 87, 9), // "sftpError"
QT_MOC_LITERAL(9, 97, 14), // "commandStarted"
QT_MOC_LITERAL(10, 112, 18), // "commandOutputReady"
QT_MOC_LITERAL(11, 131, 6), // "output"
QT_MOC_LITERAL(12, 138, 17), // "commandErrorReady"
QT_MOC_LITERAL(13, 156, 15), // "commandFinished"
QT_MOC_LITERAL(14, 172, 10), // "exitStatus"
QT_MOC_LITERAL(15, 183, 13), // "uploadStarted"
QT_MOC_LITERAL(16, 197, 14), // "uploadProgress"
QT_MOC_LITERAL(17, 212, 9), // "bytesSent"
QT_MOC_LITERAL(18, 222, 10), // "bytesTotal"
QT_MOC_LITERAL(19, 233, 14), // "uploadFinished"
QT_MOC_LITERAL(20, 248, 7), // "success"
QT_MOC_LITERAL(21, 256, 15), // "downloadStarted"
QT_MOC_LITERAL(22, 272, 16), // "downloadProgress"
QT_MOC_LITERAL(23, 289, 13), // "bytesReceived"
QT_MOC_LITERAL(24, 303, 16), // "downloadFinished"
QT_MOC_LITERAL(25, 320, 7), // "setHost"
QT_MOC_LITERAL(26, 328, 4), // "host"
QT_MOC_LITERAL(27, 333, 7), // "setPort"
QT_MOC_LITERAL(28, 341, 4), // "port"
QT_MOC_LITERAL(29, 346, 11), // "setUsername"
QT_MOC_LITERAL(30, 358, 8), // "username"
QT_MOC_LITERAL(31, 367, 11), // "setPassword"
QT_MOC_LITERAL(32, 379, 8), // "password"
QT_MOC_LITERAL(33, 388, 10), // "setTimeout"
QT_MOC_LITERAL(34, 399, 7), // "timeout"
QT_MOC_LITERAL(35, 407, 13), // "connectToHost"
QT_MOC_LITERAL(36, 421, 18), // "disconnectFromHost"
QT_MOC_LITERAL(37, 440, 14), // "executeCommand"
QT_MOC_LITERAL(38, 455, 7), // "command"
QT_MOC_LITERAL(39, 463, 10), // "uploadFile"
QT_MOC_LITERAL(40, 474, 13), // "localFilePath"
QT_MOC_LITERAL(41, 488, 14), // "remoteFilePath"
QT_MOC_LITERAL(42, 503, 12), // "downloadFile"
QT_MOC_LITERAL(43, 516, 11), // "onConnected"
QT_MOC_LITERAL(44, 528, 14), // "onDisconnected"
QT_MOC_LITERAL(45, 543, 7), // "onError"
QT_MOC_LITERAL(46, 551, 16), // "onCommandStarted"
QT_MOC_LITERAL(47, 568, 20), // "onCommandOutputReady"
QT_MOC_LITERAL(48, 589, 19), // "onCommandErrorReady"
QT_MOC_LITERAL(49, 609, 17) // "onCommandFinished"

    },
    "SshClient\0connected\0\0disconnected\0"
    "connectionError\0QSsh::SshError\0error\0"
    "sftpInitialized\0sftpError\0commandStarted\0"
    "commandOutputReady\0output\0commandErrorReady\0"
    "commandFinished\0exitStatus\0uploadStarted\0"
    "uploadProgress\0bytesSent\0bytesTotal\0"
    "uploadFinished\0success\0downloadStarted\0"
    "downloadProgress\0bytesReceived\0"
    "downloadFinished\0setHost\0host\0setPort\0"
    "port\0setUsername\0username\0setPassword\0"
    "password\0setTimeout\0timeout\0connectToHost\0"
    "disconnectFromHost\0executeCommand\0"
    "command\0uploadFile\0localFilePath\0"
    "remoteFilePath\0downloadFile\0onConnected\0"
    "onDisconnected\0onError\0onCommandStarted\0"
    "onCommandOutputReady\0onCommandErrorReady\0"
    "onCommandFinished"
};
#undef QT_MOC_LITERAL

static const uint qt_meta_data_SshClient[] = {

 // content:
       8,       // revision
       0,       // classname
       0,    0, // classinfo
      32,   14, // methods
       0,    0, // properties
       0,    0, // enums/sets
       0,    0, // constructors
       0,       // flags
      15,       // signalCount

 // signals: name, argc, parameters, tag, flags
       1,    0,  174,    2, 0x06 /* Public */,
       3,    0,  175,    2, 0x06 /* Public */,
       4,    1,  176,    2, 0x06 /* Public */,
       7,    0,  179,    2, 0x06 /* Public */,
       8,    1,  180,    2, 0x06 /* Public */,
       9,    0,  183,    2, 0x06 /* Public */,
      10,    1,  184,    2, 0x06 /* Public */,
      12,    1,  187,    2, 0x06 /* Public */,
      13,    1,  190,    2, 0x06 /* Public */,
      15,    0,  193,    2, 0x06 /* Public */,
      16,    2,  194,    2, 0x06 /* Public */,
      19,    1,  199,    2, 0x06 /* Public */,
      21,    0,  202,    2, 0x06 /* Public */,
      22,    2,  203,    2, 0x06 /* Public */,
      24,    1,  208,    2, 0x06 /* Public */,

 // slots: name, argc, parameters, tag, flags
      25,    1,  211,    2, 0x0a /* Public */,
      27,    1,  214,    2, 0x0a /* Public */,
      29,    1,  217,    2, 0x0a /* Public */,
      31,    1,  220,    2, 0x0a /* Public */,
      33,    1,  223,    2, 0x0a /* Public */,
      35,    0,  226,    2, 0x0a /* Public */,
      36,    0,  227,    2, 0x0a /* Public */,
      37,    1,  228,    2, 0x0a /* Public */,
      39,    2,  231,    2, 0x0a /* Public */,
      42,    2,  236,    2, 0x0a /* Public */,
      43,    0,  241,    2, 0x08 /* Private */,
      44,    0,  242,    2, 0x08 /* Private */,
      45,    1,  243,    2, 0x08 /* Private */,
      46,    0,  246,    2, 0x08 /* Private */,
      47,    0,  247,    2, 0x08 /* Private */,
      48,    0,  248,    2, 0x08 /* Private */,
      49,    1,  249,    2, 0x08 /* Private */,

 // signals: parameters
    QMetaType::Void,
    QMetaType::Void,
    QMetaType::Void, 0x80000000 | 5,    6,
    QMetaType::Void,
    QMetaType::Void, QMetaType::QString,    6,
    QMetaType::Void,
    QMetaType::Void, QMetaType::QString,   11,
    QMetaType::Void, QMetaType::QString,    6,
    QMetaType::Void, QMetaType::Int,   14,
    QMetaType::Void,
    QMetaType::Void, QMetaType::LongLong, QMetaType::LongLong,   17,   18,
    QMetaType::Void, QMetaType::Bool,   20,
    QMetaType::Void,
    QMetaType::Void, QMetaType::LongLong, QMetaType::LongLong,   23,   18,
    QMetaType::Void, QMetaType::Bool,   20,

 // slots: parameters
    QMetaType::Void, QMetaType::QString,   26,
    QMetaType::Void, QMetaType::Int,   28,
    QMetaType::Void, QMetaType::QString,   30,
    QMetaType::Void, QMetaType::QString,   32,
    QMetaType::Void, QMetaType::Int,   34,
    QMetaType::Void,
    QMetaType::Void,
    QMetaType::Void, QMetaType::QString,   38,
    QMetaType::Void, QMetaType::QString, QMetaType::QString,   40,   41,
    QMetaType::Void, QMetaType::QString, QMetaType::QString,   41,   40,
    QMetaType::Void,
    QMetaType::Void,
    QMetaType::Void, 0x80000000 | 5,    6,
    QMetaType::Void,
    QMetaType::Void,
    QMetaType::Void,
    QMetaType::Void, QMetaType::Int,   14,

       0        // eod
};

void SshClient::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    if (_c == QMetaObject::InvokeMetaMethod) {
        SshClient *_t = static_cast<SshClient *>(_o);
        Q_UNUSED(_t)
        switch (_id) {
        case 0: _t->connected(); break;
        case 1: _t->disconnected(); break;
        case 2: _t->connectionError((*reinterpret_cast< QSsh::SshError(*)>(_a[1]))); break;
        case 3: _t->sftpInitialized(); break;
        case 4: _t->sftpError((*reinterpret_cast< const QString(*)>(_a[1]))); break;
        case 5: _t->commandStarted(); break;
        case 6: _t->commandOutputReady((*reinterpret_cast< const QString(*)>(_a[1]))); break;
        case 7: _t->commandErrorReady((*reinterpret_cast< const QString(*)>(_a[1]))); break;
        case 8: _t->commandFinished((*reinterpret_cast< int(*)>(_a[1]))); break;
        case 9: _t->uploadStarted(); break;
        case 10: _t->uploadProgress((*reinterpret_cast< qint64(*)>(_a[1])),(*reinterpret_cast< qint64(*)>(_a[2]))); break;
        case 11: _t->uploadFinished((*reinterpret_cast< bool(*)>(_a[1]))); break;
        case 12: _t->downloadStarted(); break;
        case 13: _t->downloadProgress((*reinterpret_cast< qint64(*)>(_a[1])),(*reinterpret_cast< qint64(*)>(_a[2]))); break;
        case 14: _t->downloadFinished((*reinterpret_cast< bool(*)>(_a[1]))); break;
        case 15: _t->setHost((*reinterpret_cast< const QString(*)>(_a[1]))); break;
        case 16: _t->setPort((*reinterpret_cast< int(*)>(_a[1]))); break;
        case 17: _t->setUsername((*reinterpret_cast< const QString(*)>(_a[1]))); break;
        case 18: _t->setPassword((*reinterpret_cast< const QString(*)>(_a[1]))); break;
        case 19: _t->setTimeout((*reinterpret_cast< int(*)>(_a[1]))); break;
        case 20: _t->connectToHost(); break;
        case 21: _t->disconnectFromHost(); break;
        case 22: _t->executeCommand((*reinterpret_cast< const QString(*)>(_a[1]))); break;
        case 23: _t->uploadFile((*reinterpret_cast< const QString(*)>(_a[1])),(*reinterpret_cast< const QString(*)>(_a[2]))); break;
        case 24: _t->downloadFile((*reinterpret_cast< const QString(*)>(_a[1])),(*reinterpret_cast< const QString(*)>(_a[2]))); break;
        case 25: _t->onConnected(); break;
        case 26: _t->onDisconnected(); break;
        case 27: _t->onError((*reinterpret_cast< QSsh::SshError(*)>(_a[1]))); break;
        case 28: _t->onCommandStarted(); break;
        case 29: _t->onCommandOutputReady(); break;
        case 30: _t->onCommandErrorReady(); break;
        case 31: _t->onCommandFinished((*reinterpret_cast< int(*)>(_a[1]))); break;
        default: ;
        }
    } else if (_c == QMetaObject::IndexOfMethod) {
        int *result = reinterpret_cast<int *>(_a[0]);
        {
            using _t = void (SshClient::*)();
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::connected)) {
                *result = 0;
                return;
            }
        }
        {
            using _t = void (SshClient::*)();
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::disconnected)) {
                *result = 1;
                return;
            }
        }
        {
            using _t = void (SshClient::*)(QSsh::SshError );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::connectionError)) {
                *result = 2;
                return;
            }
        }
        {
            using _t = void (SshClient::*)();
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::sftpInitialized)) {
                *result = 3;
                return;
            }
        }
        {
            using _t = void (SshClient::*)(const QString & );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::sftpError)) {
                *result = 4;
                return;
            }
        }
        {
            using _t = void (SshClient::*)();
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::commandStarted)) {
                *result = 5;
                return;
            }
        }
        {
            using _t = void (SshClient::*)(const QString & );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::commandOutputReady)) {
                *result = 6;
                return;
            }
        }
        {
            using _t = void (SshClient::*)(const QString & );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::commandErrorReady)) {
                *result = 7;
                return;
            }
        }
        {
            using _t = void (SshClient::*)(int );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::commandFinished)) {
                *result = 8;
                return;
            }
        }
        {
            using _t = void (SshClient::*)();
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::uploadStarted)) {
                *result = 9;
                return;
            }
        }
        {
            using _t = void (SshClient::*)(qint64 , qint64 );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::uploadProgress)) {
                *result = 10;
                return;
            }
        }
        {
            using _t = void (SshClient::*)(bool );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::uploadFinished)) {
                *result = 11;
                return;
            }
        }
        {
            using _t = void (SshClient::*)();
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::downloadStarted)) {
                *result = 12;
                return;
            }
        }
        {
            using _t = void (SshClient::*)(qint64 , qint64 );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::downloadProgress)) {
                *result = 13;
                return;
            }
        }
        {
            using _t = void (SshClient::*)(bool );
            if (*reinterpret_cast<_t *>(_a[1]) == static_cast<_t>(&SshClient::downloadFinished)) {
                *result = 14;
                return;
            }
        }
    }
}

QT_INIT_METAOBJECT const QMetaObject SshClient::staticMetaObject = { {
    &QObject::staticMetaObject,
    qt_meta_stringdata_SshClient.data,
    qt_meta_data_SshClient,
    qt_static_metacall,
    nullptr,
    nullptr
} };


const QMetaObject *SshClient::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *SshClient::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_meta_stringdata_SshClient.stringdata0))
        return static_cast<void*>(this);
    return QObject::qt_metacast(_clname);
}

int SshClient::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QObject::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 32)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 32;
    } else if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 32)
            *reinterpret_cast<int*>(_a[0]) = -1;
        _id -= 32;
    }
    return _id;
}

// SIGNAL 0
void SshClient::connected()
{
    QMetaObject::activate(this, &staticMetaObject, 0, nullptr);
}

// SIGNAL 1
void SshClient::disconnected()
{
    QMetaObject::activate(this, &staticMetaObject, 1, nullptr);
}

// SIGNAL 2
void SshClient::connectionError(QSsh::SshError _t1)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 2, _a);
}

// SIGNAL 3
void SshClient::sftpInitialized()
{
    QMetaObject::activate(this, &staticMetaObject, 3, nullptr);
}

// SIGNAL 4
void SshClient::sftpError(const QString & _t1)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 4, _a);
}

// SIGNAL 5
void SshClient::commandStarted()
{
    QMetaObject::activate(this, &staticMetaObject, 5, nullptr);
}

// SIGNAL 6
void SshClient::commandOutputReady(const QString & _t1)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 6, _a);
}

// SIGNAL 7
void SshClient::commandErrorReady(const QString & _t1)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 7, _a);
}

// SIGNAL 8
void SshClient::commandFinished(int _t1)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 8, _a);
}

// SIGNAL 9
void SshClient::uploadStarted()
{
    QMetaObject::activate(this, &staticMetaObject, 9, nullptr);
}

// SIGNAL 10
void SshClient::uploadProgress(qint64 _t1, qint64 _t2)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)), const_cast<void*>(reinterpret_cast<const void*>(&_t2)) };
    QMetaObject::activate(this, &staticMetaObject, 10, _a);
}

// SIGNAL 11
void SshClient::uploadFinished(bool _t1)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 11, _a);
}

// SIGNAL 12
void SshClient::downloadStarted()
{
    QMetaObject::activate(this, &staticMetaObject, 12, nullptr);
}

// SIGNAL 13
void SshClient::downloadProgress(qint64 _t1, qint64 _t2)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)), const_cast<void*>(reinterpret_cast<const void*>(&_t2)) };
    QMetaObject::activate(this, &staticMetaObject, 13, _a);
}

// SIGNAL 14
void SshClient::downloadFinished(bool _t1)
{
    void *_a[] = { nullptr, const_cast<void*>(reinterpret_cast<const void*>(&_t1)) };
    QMetaObject::activate(this, &staticMetaObject, 14, _a);
}
QT_WARNING_POP
QT_END_MOC_NAMESPACE
