/****************************************************************************
** Meta object code from reading C++ file 'Client.h'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.10.1)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../../../QSsh/Client.h"
#include <QtCore/qmetatype.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'Client.h' doesn't include <QObject>."
#elif Q_MOC_OUTPUT_REVISION != 69
#error "This file was generated using the moc from 6.10.1. It"
#error "cannot be used with the include files from this version of Qt."
#error "(The moc has changed too much.)"
#endif

#ifndef Q_CONSTINIT
#define Q_CONSTINIT
#endif

QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
QT_WARNING_DISABLE_GCC("-Wuseless-cast")
namespace {
struct qt_meta_tag_ZN4QSsh6ClientE_t {};
} // unnamed namespace

template <> constexpr inline auto QSsh::Client::qt_create_metaobjectdata<qt_meta_tag_ZN4QSsh6ClientE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "QSsh::Client",
        "sessionStateChanged",
        "",
        "SessionStates",
        "ssh2_state",
        "ssh2Error",
        "std::error_code",
        "ssh2_error",
        "openChannelsCountChanged",
        "openChannelsCount",
        "channelsCountChanged",
        "onTcpConnected",
        "onTcpDisconnected",
        "onReadyRead",
        "onChannelStateChanged",
        "state",
        "onSocketStateChanged",
        "QAbstractSocket::SocketState",
        "sessionState",
        "channelsCount",
        "AuthMethods",
        "NoAuth",
        "PublicKeyAuthentication",
        "PasswordAuthentication",
        "NotEstableshed",
        "StartingSession",
        "GetAuthMethods",
        "Authentication",
        "Established",
        "FailedToEstablshed",
        "Closing",
        "Closed",
        "Aborted"
    };

    QtMocHelpers::UintData qt_methods {
        // Signal 'sessionStateChanged'
        QtMocHelpers::SignalData<void(enum SessionStates)>(1, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 4 },
        }}),
        // Signal 'ssh2Error'
        QtMocHelpers::SignalData<void(std::error_code)>(5, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 7 },
        }}),
        // Signal 'openChannelsCountChanged'
        QtMocHelpers::SignalData<void(int)>(8, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::Int, 9 },
        }}),
        // Signal 'channelsCountChanged'
        QtMocHelpers::SignalData<void(int)>(10, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::Int, 9 },
        }}),
        // Slot 'onTcpConnected'
        QtMocHelpers::SlotData<void()>(11, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onTcpDisconnected'
        QtMocHelpers::SlotData<void()>(12, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onReadyRead'
        QtMocHelpers::SlotData<void()>(13, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onChannelStateChanged'
        QtMocHelpers::SlotData<void(int)>(14, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::Int, 15 },
        }}),
        // Slot 'onSocketStateChanged'
        QtMocHelpers::SlotData<void(const QAbstractSocket::SocketState &)>(16, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 17, 15 },
        }}),
    };
    QtMocHelpers::UintData qt_properties {
        // property 'sessionState'
        QtMocHelpers::PropertyData<enum SessionStates>(18, 0x80000000 | 3, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 0),
        // property 'channelsCount'
        QtMocHelpers::PropertyData<int>(19, QMetaType::Int, QMC::DefaultPropertyFlags, 3),
        // property 'openChannelsCount'
        QtMocHelpers::PropertyData<int>(9, QMetaType::Int, QMC::DefaultPropertyFlags, 2),
    };
    QtMocHelpers::UintData qt_enums {
        // enum 'AuthMethods'
        QtMocHelpers::EnumData<enum AuthMethods>(20, 20, QMC::EnumFlags{}).add({
            {   21, AuthMethods::NoAuth },
            {   22, AuthMethods::PublicKeyAuthentication },
            {   23, AuthMethods::PasswordAuthentication },
        }),
        // enum 'SessionStates'
        QtMocHelpers::EnumData<enum SessionStates>(3, 3, QMC::EnumFlags{}).add({
            {   24, SessionStates::NotEstableshed },
            {   25, SessionStates::StartingSession },
            {   26, SessionStates::GetAuthMethods },
            {   27, SessionStates::Authentication },
            {   28, SessionStates::Established },
            {   29, SessionStates::FailedToEstablshed },
            {   30, SessionStates::Closing },
            {   31, SessionStates::Closed },
            {   32, SessionStates::Aborted },
        }),
    };
    return QtMocHelpers::metaObjectData<Client, qt_meta_tag_ZN4QSsh6ClientE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject QSsh::Client::staticMetaObject = { {
    QMetaObject::SuperData::link<QTcpSocket::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN4QSsh6ClientE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN4QSsh6ClientE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN4QSsh6ClientE_t>.metaTypes,
    nullptr
} };

void QSsh::Client::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<Client *>(_o);
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: _t->sessionStateChanged((*reinterpret_cast<std::add_pointer_t<enum SessionStates>>(_a[1]))); break;
        case 1: _t->ssh2Error((*reinterpret_cast<std::add_pointer_t<std::error_code>>(_a[1]))); break;
        case 2: _t->openChannelsCountChanged((*reinterpret_cast<std::add_pointer_t<int>>(_a[1]))); break;
        case 3: _t->channelsCountChanged((*reinterpret_cast<std::add_pointer_t<int>>(_a[1]))); break;
        case 4: _t->onTcpConnected(); break;
        case 5: _t->onTcpDisconnected(); break;
        case 6: _t->onReadyRead(); break;
        case 7: _t->onChannelStateChanged((*reinterpret_cast<std::add_pointer_t<int>>(_a[1]))); break;
        case 8: _t->onSocketStateChanged((*reinterpret_cast<std::add_pointer_t<QAbstractSocket::SocketState>>(_a[1]))); break;
        default: ;
        }
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        switch (_id) {
        default: *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType(); break;
        case 8:
            switch (*reinterpret_cast<int*>(_a[1])) {
            default: *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType(); break;
            case 0:
                *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType::fromType< QAbstractSocket::SocketState >(); break;
            }
            break;
        }
    }
    if (_c == QMetaObject::IndexOfMethod) {
        if (QtMocHelpers::indexOfMethod<void (Client::*)(SessionStates )>(_a, &Client::sessionStateChanged, 0))
            return;
        if (QtMocHelpers::indexOfMethod<void (Client::*)(std::error_code )>(_a, &Client::ssh2Error, 1))
            return;
        if (QtMocHelpers::indexOfMethod<void (Client::*)(int )>(_a, &Client::openChannelsCountChanged, 2))
            return;
        if (QtMocHelpers::indexOfMethod<void (Client::*)(int )>(_a, &Client::channelsCountChanged, 3))
            return;
    }
    if (_c == QMetaObject::ReadProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: *reinterpret_cast<enum SessionStates*>(_v) = _t->sessionState(); break;
        case 1: *reinterpret_cast<int*>(_v) = _t->channelsCount(); break;
        case 2: *reinterpret_cast<int*>(_v) = _t->openChannelsCount(); break;
        default: break;
        }
    }
}

const QMetaObject *QSsh::Client::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *QSsh::Client::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN4QSsh6ClientE_t>.strings))
        return static_cast<void*>(this);
    return QTcpSocket::qt_metacast(_clname);
}

int QSsh::Client::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QTcpSocket::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 9)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 9;
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 9)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 9;
    }
    if (_c == QMetaObject::ReadProperty || _c == QMetaObject::WriteProperty
            || _c == QMetaObject::ResetProperty || _c == QMetaObject::BindableProperty
            || _c == QMetaObject::RegisterPropertyMetaType) {
        qt_static_metacall(this, _c, _id, _a);
        _id -= 3;
    }
    return _id;
}

// SIGNAL 0
void QSsh::Client::sessionStateChanged(SessionStates _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 0, nullptr, _t1);
}

// SIGNAL 1
void QSsh::Client::ssh2Error(std::error_code _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 1, nullptr, _t1);
}

// SIGNAL 2
void QSsh::Client::openChannelsCountChanged(int _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 2, nullptr, _t1);
}

// SIGNAL 3
void QSsh::Client::channelsCountChanged(int _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 3, nullptr, _t1);
}
QT_WARNING_POP
