#ifndef __KESTREL_DARWIN_ICON_HELPERS_H__
#define __KESTREL_DARWIN_ICON_HELPERS_H__

#include "kestrel-core.h"

typedef gpointer KestrelNativeImage;

GVariant * _kestrel_icon_from_file (const gchar * filename, guint target_width, guint target_height);
GVariant * _kestrel_icon_from_native_image_scaled_to (KestrelNativeImage native_image, guint target_width, guint target_height);

#endif
