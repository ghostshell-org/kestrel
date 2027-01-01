/*
 * Copyright (C) 2008-2019 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmalloccountsampler.h"

#include "resincallcountsampler.h"
#include "resininterceptor.h"

#include <stdlib.h>

ResinSampler *
resin_malloc_count_sampler_new (void)
{
  return resin_call_count_sampler_new (
      RESIN_FUNCPTR_TO_POINTER (malloc),
      RESIN_FUNCPTR_TO_POINTER (calloc),
      RESIN_FUNCPTR_TO_POINTER (realloc),
      NULL);
}

ResinSampler *
resin_malloc_count_sampler_new_with_heap_apis (const ResinHeapApiList * heap_apis)
{
  ResinCallCountSampler * sampler;
  ResinInterceptor * interceptor;
  guint i;

  interceptor = resin_interceptor_obtain ();
  resin_interceptor_ignore_current_thread (interceptor);
  resin_interceptor_begin_transaction (interceptor);

  sampler = RESIN_CALL_COUNT_SAMPLER (resin_call_count_sampler_new (NULL));

  for (i = 0; i != heap_apis->len; i++)
  {
    const ResinHeapApi * api = resin_heap_api_list_get_nth (heap_apis, i);

    resin_call_count_sampler_add_function (sampler,
        RESIN_FUNCPTR_TO_POINTER (api->malloc));
    resin_call_count_sampler_add_function (sampler,
        RESIN_FUNCPTR_TO_POINTER (api->calloc));
    resin_call_count_sampler_add_function (sampler,
        RESIN_FUNCPTR_TO_POINTER (api->realloc));
  }

  resin_interceptor_end_transaction (interceptor);
  resin_interceptor_unignore_current_thread (interceptor);
  g_object_unref (interceptor);

  return RESIN_SAMPLER (sampler);
}
