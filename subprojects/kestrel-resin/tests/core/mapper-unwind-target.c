/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

typedef void (* ResinTestUnwindCallback) (void * user_data);

static volatile unsigned int resin_test_mapped_sink = 0;

unsigned int
resin_test_mapped_invoke (ResinTestUnwindCallback callback,
                        void * user_data)
{
  callback (user_data);

  resin_test_mapped_sink++;

  return resin_test_mapped_sink;
}
