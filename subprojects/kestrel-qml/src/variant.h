#ifndef KESTRELQML_VARIANT_H
#define KESTRELQML_VARIANT_H

#include <kestrel-core.h>
#include <QVariantMap>

namespace Kestrel
{
    QVariantMap parseParametersDict(GHashTable *dict);
    QVariant parseVariant(GVariant *v);
};

#endif
