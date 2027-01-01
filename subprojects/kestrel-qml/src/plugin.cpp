#include <kestrel-core.h>

#include "plugin.h"

#include "application.h"
#include "device.h"
#include "kestrel.h"
#include "iconprovider.h"
#include "process.h"
#include "script.h"

#include <qqml.h>

static QObject *createKestrelSingleton(QQmlEngine *engine, QJSEngine *scriptEngine)
{
    Q_UNUSED(engine);
    Q_UNUSED(scriptEngine);

    return Kestrel::instance();
}

void KestrelQmlPlugin::registerTypes(const char *uri)
{
    qRegisterMetaType<QList<Application *>>("QList<Application *>");
    qRegisterMetaType<QList<Process *>>("QList<Process *>");
    qRegisterMetaType<QSet<unsigned int>>("QSet<unsigned int>");
    qRegisterMetaType<Device::Type>("Device::Type");
    qRegisterMetaType<SessionEntry::DetachReason>("SessionEntry::DetachReason");
    qRegisterMetaType<Script::Status>("Script::Status");
    qRegisterMetaType<Script::Runtime>("Script::Runtime");
    qRegisterMetaType<ScriptInstance::Status>("ScriptInstance::Status");

    qmlRegisterSingletonType<Kestrel>(uri, 1, 0, "Kestrel", createKestrelSingleton);
}

void KestrelQmlPlugin::initializeEngine(QQmlEngine *engine, const char *uri)
{
    Q_UNUSED(uri);

    // Ensure Kestrel is initialized.
    Kestrel::instance();

    engine->addImageProvider("kestrel", IconProvider::instance());
}
