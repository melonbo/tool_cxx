/****************************************************************************
** Meta object code from reading C++ file 'Process.h'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.10.1)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../../../QSsh/Process.h"
#include <QtCore/qmetatype.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'Process.h' doesn't include <QObject>."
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
struct qt_meta_tag_ZN4QSsh7ProcessE_t {};
} // unnamed namespace

template <> constexpr inline auto QSsh::Process::qt_create_metaobjectdata<qt_meta_tag_ZN4QSsh7ProcessE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "QSsh::Process",
        "processStateChanged",
        "",
        "ProcessStates",
        "processState",
        "onChannelStateChanged",
        "ChannelStates",
        "state",
        "NotStarted",
        "Starting",
        "Started",
        "FailedToStart",
        "Finishing",
        "Finished"
    };

    QtMocHelpers::UintData qt_methods {
        // Signal 'processStateChanged'
        QtMocHelpers::SignalData<void(enum ProcessStates)>(1, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 4 },
        }}),
        // Slot 'onChannelStateChanged'
        QtMocHelpers::SlotData<void(const ChannelStates &)>(5, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 6, 7 },
        }}),
    };
    QtMocHelpers::UintData qt_properties {
        // property 'processState'
        QtMocHelpers::PropertyData<enum ProcessStates>(4, 0x80000000 | 3, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 0),
    };
    QtMocHelpers::UintData qt_enums {
        // enum 'ProcessStates'
        QtMocHelpers::EnumData<enum ProcessStates>(3, 3, QMC::EnumFlags{}).add({
            {    8, ProcessStates::NotStarted },
            {    9, ProcessStates::Starting },
            {   10, ProcessStates::Started },
            {   11, ProcessStates::FailedToStart },
            {   12, ProcessStates::Finishing },
            {   13, ProcessStates::Finished },
        }),
    };
    return QtMocHelpers::metaObjectData<Process, qt_meta_tag_ZN4QSsh7ProcessE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject QSsh::Process::staticMetaObject = { {
    QMetaObject::SuperData::link<Channel::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN4QSsh7ProcessE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN4QSsh7ProcessE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN4QSsh7ProcessE_t>.metaTypes,
    nullptr
} };

void QSsh::Process::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<Process *>(_o);
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: _t->processStateChanged((*reinterpret_cast<std::add_pointer_t<enum ProcessStates>>(_a[1]))); break;
        case 1: _t->onChannelStateChanged((*reinterpret_cast<std::add_pointer_t<ChannelStates>>(_a[1]))); break;
        default: ;
        }
    }
    if (_c == QMetaObject::IndexOfMethod) {
        if (QtMocHelpers::indexOfMethod<void (Process::*)(ProcessStates )>(_a, &Process::processStateChanged, 0))
            return;
    }
    if (_c == QMetaObject::ReadProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: *reinterpret_cast<enum ProcessStates*>(_v) = _t->processState(); break;
        default: break;
        }
    }
}

const QMetaObject *QSsh::Process::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *QSsh::Process::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN4QSsh7ProcessE_t>.strings))
        return static_cast<void*>(this);
    return Channel::qt_metacast(_clname);
}

int QSsh::Process::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = Channel::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 2)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 2;
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 2)
            *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType();
        _id -= 2;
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
void QSsh::Process::processStateChanged(ProcessStates _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 0, nullptr, _t1);
}
QT_WARNING_POP
