#ifndef __KESTREL_PIPE_GLUE_H__
#define __KESTREL_PIPE_GLUE_H__

#include "kestrel-pipe.h"

#define KESTREL_TYPE_WINDOWS_PIPE_INPUT_STREAM (kestrel_windows_pipe_input_stream_get_type ())
#define KESTREL_TYPE_WINDOWS_PIPE_OUTPUT_STREAM (kestrel_windows_pipe_output_stream_get_type ())

G_DECLARE_FINAL_TYPE (KestrelWindowsPipeInputStream, kestrel_windows_pipe_input_stream, KESTREL, WINDOWS_PIPE_INPUT_STREAM, GInputStream)
G_DECLARE_FINAL_TYPE (KestrelWindowsPipeOutputStream, kestrel_windows_pipe_output_stream, KESTREL, WINDOWS_PIPE_OUTPUT_STREAM, GOutputStream)

#endif
