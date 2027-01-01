#include <glib.h>

#ifdef _MSC_VER
# define RESIN_NOINLINE __declspec (noinline)
#else
# define RESIN_NOINLINE __attribute__ ((noinline))
#endif

gpointer RESIN_NOINLINE
resin_test_target_function (GString * str)
{
  if (str != NULL)
    g_string_append_c (str, '|');
  else
    g_usleep (G_USEC_PER_SEC / 100);

  return NULL;
}

static guint resin_test_target_functions_counter = 0;

gpointer RESIN_NOINLINE
resin_test_target_nop_function_a (gpointer data)
{
  resin_test_target_functions_counter++;

  return GSIZE_TO_POINTER (0x1337);
}

gpointer RESIN_NOINLINE
resin_test_target_nop_function_b (gpointer data)
{
  resin_test_target_functions_counter += 2;

  return GSIZE_TO_POINTER (2);
}

gpointer RESIN_NOINLINE
resin_test_target_nop_function_c (gpointer data)
{
  resin_test_target_functions_counter += 3;

  resin_test_target_nop_function_a (data);

  return GSIZE_TO_POINTER (3);
}
