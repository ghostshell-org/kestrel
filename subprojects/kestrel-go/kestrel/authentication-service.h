#ifndef __AUTHENTICATION_SERVICE_H__
#define __AUTHENTICATION_SERVICE_H__

#include <kestrel-core.h>

#define KESTREL_TYPE_GO_AUTHENTICATION_SERVICE (kestrel_go_authentication_service_get_type ())
G_DECLARE_FINAL_TYPE (GoAuthenticationService, kestrel_go_authentication_service, KESTREL, GO_AUTHENTICATION_SERVICE, GObject)

GoAuthenticationService * kestrel_go_authentication_service_new (void * callback);

#endif 