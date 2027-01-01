#include "server-darwin.h"

#include "darwin/policyd.h"

#import <Foundation/Foundation.h>

static volatile BOOL kestrel_run_loop_running = NO;

void
_kestrel_server_start_run_loop (void)
{
  NSRunLoop * loop = [NSRunLoop mainRunLoop];

  kestrel_run_loop_running = YES;
  while (kestrel_run_loop_running && [loop runMode:NSDefaultRunLoopMode beforeDate:[NSDate distantFuture]])
    ;
}

void
_kestrel_server_stop_run_loop (void)
{
  kestrel_run_loop_running = NO;
  CFRunLoopStop ([[NSRunLoop mainRunLoop] getCFRunLoop]);
}

gint
_kestrel_server_policyd_main (void)
{
  return kestrel_policyd_main ();
}
