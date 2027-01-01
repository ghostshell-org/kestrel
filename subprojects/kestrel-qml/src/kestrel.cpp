#include <kestrel-core.h>

#include "kestrel.h"

#include "device.h"
#include "devicelistmodel.h"
#include "maincontext.h"

Kestrel *Kestrel::s_instance = nullptr;

Kestrel::Kestrel(QObject *parent) :
    QObject(parent),
    m_localSystem(nullptr),
    m_mainContext(nullptr)
{
    kestrel_init();

    m_mainContext.reset(new MainContext(kestrel_get_main_context()));
    m_mainContext->schedule([this] () { initialize(); });

    QMutexLocker locker(&m_mutex);
    while (m_localSystem == nullptr)
        m_localSystemAvailable.wait(&m_mutex);
}

void Kestrel::initialize()
{
    m_handle = kestrel_device_manager_new();

    kestrel_device_manager_get_device_by_type(m_handle, KESTREL_DEVICE_TYPE_LOCAL, 0, nullptr,
        onGetLocalDeviceReadyWrapper, this);

    g_signal_connect_swapped(m_handle, "added", G_CALLBACK(onDeviceAddedWrapper), this);
    g_signal_connect_swapped(m_handle, "removed", G_CALLBACK(onDeviceRemovedWrapper), this);
    kestrel_device_manager_enumerate_devices(m_handle, nullptr, onEnumerateDevicesReadyWrapper, this);
}

void Kestrel::dispose()
{
    g_signal_handlers_disconnect_by_func(m_handle, GSIZE_TO_POINTER(onDeviceRemovedWrapper), this);
    g_signal_handlers_disconnect_by_func(m_handle, GSIZE_TO_POINTER(onDeviceAddedWrapper), this);
    g_object_unref(m_handle);
    m_handle = nullptr;
}

Kestrel::~Kestrel()
{
    m_localSystem = nullptr;
    qDeleteAll(m_deviceItems);
    m_deviceItems.clear();

    kestrel_device_manager_close_sync(m_handle, nullptr, nullptr);
    m_mainContext->perform([this] () { dispose(); });
    m_mainContext.reset();

    s_instance = nullptr;

    kestrel_deinit();
}

Kestrel *Kestrel::instance()
{
    if (s_instance == nullptr)
        s_instance = new Kestrel();
    return s_instance;
}

void Kestrel::onGetLocalDeviceReadyWrapper(GObject *obj, GAsyncResult *res, gpointer data)
{
    Q_UNUSED(obj);

    static_cast<Kestrel *>(data)->onGetLocalDeviceReady(res);
}

void Kestrel::onGetLocalDeviceReady(GAsyncResult *res)
{
    GError *error = nullptr;
    KestrelDevice *deviceHandle = kestrel_device_manager_get_device_by_type_finish(m_handle, res, &error);
    g_assert(error == nullptr);

    auto device = new Device(deviceHandle);
    device->moveToThread(this->thread());

    {
        QMutexLocker locker(&m_mutex);
        m_localSystem = device;
        m_localSystemAvailable.wakeOne();
    }

    QMetaObject::invokeMethod(this, "add", Qt::QueuedConnection, Q_ARG(Device *, device));

    g_object_unref(deviceHandle);
}

void Kestrel::onEnumerateDevicesReadyWrapper(GObject *obj, GAsyncResult *res, gpointer data)
{
    Q_UNUSED(obj);

    static_cast<Kestrel *>(data)->onEnumerateDevicesReady(res);
}

void Kestrel::onEnumerateDevicesReady(GAsyncResult *res)
{
    GError *error = nullptr;
    KestrelDeviceList *devices = kestrel_device_manager_enumerate_devices_finish(m_handle, res, &error);
    g_assert(error == nullptr);

    gint count = kestrel_device_list_size(devices);
    for (gint i = 0; i != count; i++) {
        KestrelDevice *device = kestrel_device_list_get(devices, i);
        onDeviceAdded(device);
        g_object_unref(device);
    }

    g_object_unref(devices);
}

void Kestrel::onDeviceAddedWrapper(Kestrel *self, KestrelDevice *deviceHandle)
{
    self->onDeviceAdded(deviceHandle);
}

void Kestrel::onDeviceRemovedWrapper(Kestrel *self, KestrelDevice *deviceHandle)
{
    self->onDeviceRemoved(deviceHandle);
}

void Kestrel::onDeviceAdded(KestrelDevice *deviceHandle)
{
    if (deviceHandle == m_localSystem->handle())
        return;

    auto device = new Device(deviceHandle);
    device->moveToThread(this->thread());

    QMetaObject::invokeMethod(this, "add", Qt::QueuedConnection, Q_ARG(Device *, device));
}

void Kestrel::onDeviceRemoved(KestrelDevice *deviceHandle)
{
    QMetaObject::invokeMethod(this, "removeById", Qt::QueuedConnection, Q_ARG(QString, kestrel_device_get_id(deviceHandle)));
}

void Kestrel::add(Device *device)
{
    device->setParent(this);
    m_deviceItems.append(device);
    Q_EMIT deviceAdded(device);
}

void Kestrel::removeById(QString id)
{
    for (int i = 0; i != m_deviceItems.size(); i++) {
        auto device = m_deviceItems.at(i);
        if (device->id() == id) {
            m_deviceItems.removeAt(i);
            Q_EMIT deviceRemoved(device);
            delete device;
            break;
        }
    }
}
