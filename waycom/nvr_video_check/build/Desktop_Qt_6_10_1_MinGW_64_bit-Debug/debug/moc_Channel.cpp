/****************************************************************************
** Meta object code from reading C++ file 'Channel.h'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.10.1)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../../../QSsh/Channel.h"
#include <QtCore/qmetatype.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'Channel.h' doesn't include <QObject>."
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
struct qt_meta_tag_ZN4QSsh7ChannelE_t {};
} // unnamed namespace

template <> constexpr inline auto QSsh::Channel::qt_create_metaobjectdata<qt_meta_tag_ZN4QSsh7ChannelE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "QSsh::Channel",
        "ssh2Error",
        "",
        "std::error_code",
        "ssh2_error",
        "channelStateChanged",
        "ChannelStates",
        "channelState",
        "newChannelData",
        "data",
        "ChannelStream",
        "stream_id",
        "NotOpen",
        "Opening",
        "FailedToOpen",
        "Opened",
        "Closing",
        "Closed"
    };

    QtMocHelpers::UintData qt_methods {
        // Signal 'ssh2Error'
        QtMocHelpers::SignalData<void(std::error_code)>(1, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 4 },
        }}),
        // Signal 'channelStateChanged'
        QtMocHelpers::SignalData<void(enum ChannelStates)>(5, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 7 },
        }}),
        // Signal 'newChannelData'
        QtMocHelpers::SignalData<void(QByteArray, enum ChannelStream)>(8, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QByteArray, 9 }, { 0x80000000 | 10, 11 },
        }}),
    };
    QtMocHelpers::UintData qt_properties {
        // property 'channelState'
        QtMocHelpers::PropertyData<enum ChannelStates>(7, 0x80000000 | 6, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
    };
    QtMocHelpers::UintData qt_enums {
        // enum 'ChannelStates'
        QtMocHelpers::EnumData<enum ChannelStates>(6, 6, QMC::EnumFlags{}).add({
            {   12, ChannelStates::NotOpen },
            {   13, ChannelStates::Opening },
            {   14, ChannelStates::FailedToOpen },
            {   15, ChannelStates::Opened },
            {   16, ChannelStates::Closing },
            {   17, ChannelStates::Closed },
        }),
    };
    return QtMocHelpers::metaObjectData<Channel, qt_meta_tag_ZN4QSsh7ChannelE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject QSsh::Channel::staticMetaObject = { {
    QMetaObject::SuperData::link<QIODevice::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN4QSsh7ChannelE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN4QSsh7ChannelE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN4QSsh7ChannelE_t>.metaTypes,
    nullptr
} };

void QSsh::Channel::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<Channel *>(_o);
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: _t->ssh2Error((*reinterpret_cast<std::add_pointer_t<std::error_code>>(_a[1]))); break;
        case 1: _t->channelStateChanged((*reinterpret_cast<std::add_pointer_t<enum ChannelStates>>(_a[1]))); break;
        case 2: _t->newChannelData((*reinterpret_cast<std::add_pointer_t<QByteArray>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<enum ChannelStream>>(_a[2]))); break;
        default: ;
        }
    }
    if (_c == QMetaObject::IndexOfMethod) {
        if (QtMocHelpers::indexOfMethod<void (Channel::*)(std::error_code )>(_a, &Channel::ssh2Error, 0))
            return;
        if (QtMocHelpers::indexOfMethod<void (Channel::*)(ChannelStates )>(_a, &Channel::channelStateChanged, 1))
            return;
        if (QtMocHelpers::indexOfMethod<void (Channel::*)(QByteArray , ChannelStream )>(_a, &Channel::newChannelData, 2))
            return;
    }
    if (_c == QMetaObject::ReadProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: *reinterpret_cast<enum ChannelStates*>(_v) = _t->channelState(); break;
        default: break;
        }
    }
}

const QMetaObject *QSsh::Channel::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *QSsh::Channel::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN4QSsh7ChannelE_t>.strings))
        return static_cast<void*>(this);
    return QIODevice::qt_metacast(_clname);
}

int QSsh::Channel::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QIODevice::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 3)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 3;
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 3)
            *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType();
        _id -= 3;
    }
    if (_c == QMetaObject::ReadProperty || _c == QMetaObject::WriteProperty
            || _c == QMetaObject::ResetProperty || _c == QMetaObject::BindableProperty
            || _c == QMetaObject::RegisterPropertyMetaType) {
        qt_static_metacall(this, _c, _id, _a);
        _id -= 1;
    }
    return _id;
}

// SIGNAL 0
void QSsh::Channel::ssh2Error(std::error_code _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 0, nullptr, _t1);
}

// SIGNAL 1
void QSsh::Channel::channelStateChanged(ChannelStates _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 1, nullptr, _t1);
}

// SIGNAL 2
void QSsh::Channel::newChannelData(QByteArray _t1, ChannelStream _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 2, nullptr, _t1, _t2);
}
QT_WARNING_POP
