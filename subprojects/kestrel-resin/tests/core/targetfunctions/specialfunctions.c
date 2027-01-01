#include <glib.h>

#ifdef _MSC_VER
# define RESIN_NOINLINE __declspec (noinline)
#else
# define RESIN_NOINLINE __attribute__ ((noinline))
#endif

gpointer RESIN_NOINLINE
resin_test_special_function (GString * str)
{
  if (str != NULL)
    g_string_append_c (str, '|');
  else
    g_usleep (G_USEC_PER_SEC / 100);

  return NULL;
}
