#include <assert.h>
#include <intrusive.h>
#include <intrusive/list.h>
#include <jerryscript-core.h>
#include <jerryscript-port.h>
#include <jerryscript-types.h>
#include <jerryscript.h>
#include <js.h>
#include <limits.h>
#include <math.h>
#include <path.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <utf.h>
#include <uv.h>
#include <wchar.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#endif

#ifndef thread_local
#ifdef _WIN32
#define thread_local __declspec(thread)
#else
#define thread_local _Thread_local
#endif
#endif

#define JS_STRING_LITERAL(x) #x
#define JS_STRING(x)         JS_STRING_LITERAL(x)

typedef struct js_callback_s js_callback_t;
typedef struct js_finalizer_s js_finalizer_t;
typedef struct js_finalizer_list_s js_finalizer_list_t;
typedef struct js_delegate_s js_delegate_t;
typedef struct js_arraybuffer_header_s js_arraybuffer_header_t;
typedef struct js_arraybuffer_attachment_s js_arraybuffer_attachment_t;
typedef struct js_promise_rejection_s js_promise_rejection_t;
typedef struct js_microtask_s js_microtask_t;
typedef struct js_threadsafe_queue_s js_threadsafe_queue_t;
typedef struct js_teardown_task_s js_teardown_task_t;
typedef struct js_teardown_queue_s js_teardown_queue_t;
typedef struct js_env_scope_s js_env_scope_t;

struct js_deferred_teardown_s {
  js_env_t *env;
};

struct js_teardown_task_s {
  enum {
    js_immediate_teardown,
    js_deferred_teardown,
  } type;

  union {
    struct {
      js_teardown_cb cb;
    } immediate;

    struct {
      js_deferred_teardown_t handle;
      js_deferred_teardown_cb cb;
    } deferred;
  };

  void *data;
  intrusive_list_node_t list;
};

struct js_teardown_queue_s {
  intrusive_list_t tasks;
};

struct js_platform_s {
  uv_loop_t *loop;
};

struct js_env_s {
  uv_loop_t *loop;
  uv_prepare_t prepare;
  uv_check_t check;
  uv_async_t teardown;
  int active_handles;

  jerry_context_t *context;
  size_t context_size;

  js_platform_t *platform;
  js_handle_scope_t *scope;

  uint32_t refs;
  uint32_t depth;

  jerry_value_t realm;
  jerry_value_t bindings;
  jerry_value_t exception;
  jerry_value_t continuation;
  js_continuation_scope_t *continuation_scope;

  jerry_value_t default_module_id;

  int64_t external_memory;

  bool destroying;
  bool closing;
  bool terminating;

  js_promise_rejection_t *promise_rejections;

  intrusive_list_t deferreds;
  intrusive_list_t threadsafe_functions;

  js_teardown_queue_t teardown_queue;

  struct {
    js_uncaught_exception_cb uncaught_exception;
    void *uncaught_exception_data;

    js_unhandled_rejection_cb unhandled_rejection;
    void *unhandled_rejection_data;

    js_stack_emptied_cb stack_emptied;
    void *stack_emptied_data;

    js_dynamic_import_cb dynamic_import;
    void *dynamic_import_data;
  } callbacks;
};

struct js_continuation_scope_s {
  js_continuation_scope_t *parent;
  jerry_value_t previous;
};

struct js_env_scope_s {
  jerry_context_t *context;
  size_t context_size;
};

struct js_context_s {
  jerry_value_t realm;
  jerry_value_t previous;
};

struct js_value_s;

struct js_handle_scope_s {
  js_handle_scope_t *parent;
  jerry_value_t *values;
  size_t len;
  size_t capacity;
};

struct js_escapable_handle_scope_s {
  js_handle_scope_t *parent;
};

struct js_module_s {
  js_env_t *env;
  char *name;
  jerry_value_t handle;
  jerry_value_t id;
  jerry_value_t user_value;
  js_module_meta_cb meta;
  void *meta_data;
  js_module_resolve_cb resolve;
  void *resolve_data;
  js_module_evaluate_cb evaluate;
  void *evaluate_data;
};

struct js_script_s {
  js_env_t *env;
  char *name;
  size_t name_len;
  int offset;
  jerry_value_t source;
  jerry_value_t realm;
  jerry_value_t handle;
  jerry_value_t id;
  jerry_value_t user_value;
  bool snapshot;
};

struct js_code_cache_s {
  void *data;
};

struct js_ref_s {
  jerry_value_t value;
  uint32_t count;
  jerry_value_t symbol;
  bool finalized;
};

struct js_deferred_s {
  jerry_value_t promise;
  intrusive_list_node_t list;
};

struct js_string_view_s {
  jerry_size_t len;
  jerry_char_t value[];
};

struct js_finalizer_s {
  js_env_t *env;
  void *data;
  js_finalize_cb cb;
  void *hint;
};

struct js_finalizer_list_s {
  js_finalizer_t finalizer;
  js_finalizer_list_t *next;
};

struct js_delegate_s {
  js_env_t *env;
  js_delegate_callbacks_t callbacks;
  void *data;
  js_finalize_cb finalize_cb;
  void *finalize_hint;
};

struct js_callback_s {
  js_env_t *env;
  js_function_cb cb;
  void *data;
};

struct js_callback_info_s {
  js_callback_t *callback;
  const jerry_call_info_t *info;
  const jerry_value_t *argv;
  jerry_length_t argc;
};

struct js_arraybuffer_header_s {
  atomic_int references;
  jerry_length_t len;
  uint8_t data[];
};

struct js_arraybuffer_backing_store_s {
  atomic_int references;
  jerry_length_t len;
  uint8_t *data;
  bool external;
  js_finalize_cb finalize_cb;
  void *finalize_hint;
};

struct js_arraybuffer_attachment_s {
  enum {
    js_arraybuffer_finalizer = 1,
    js_arraybuffer_backing_store = 2,
  } type;

  union {
    js_finalizer_t finalizer;
    js_arraybuffer_backing_store_t *backing_store;
  };
};

struct js_promise_rejection_s {
  jerry_value_t promise;
  jerry_value_t reason;
  jerry_value_t continuation;
  js_promise_rejection_t *next;
};

struct js_microtask_s {
  js_env_t *env;
  js_task_cb cb;
  void *data;
};

static const uint8_t js_threadsafe_function_idle = 0x0;
static const uint8_t js_threadsafe_function_running = 0x1;
static const uint8_t js_threadsafe_function_pending = 0x2;

struct js_threadsafe_queue_s {
  void **queue;
  size_t len;
  size_t capacity;
  size_t head;
  size_t tail;
};

struct js_threadsafe_function_s {
  jerry_value_t function;
  js_env_t *env;
  uv_async_t async;
  uv_mutex_t lock;
  uv_cond_t available;
  js_threadsafe_queue_t queue;
  size_t queue_limit;

  enum {
    js_threadsafe_function_open,
    js_threadsafe_function_closing,
    js_threadsafe_function_closed,
  } state;

  size_t thread_count;
  bool aborted;
  atomic_int dispatch_state;
  bool handle_closing;
  void *context;
  js_finalize_cb finalize_cb;
  void *finalize_hint;
  js_threadsafe_function_cb cb;
  intrusive_list_node_t list;
};

static thread_local uint64_t jerry_heap_size;
static thread_local jerry_context_t *jerry_context = NULL;
static thread_local size_t jerry_context_size = 0;

size_t
jerry_port_context_alloc(size_t context_size) {
  uint64_t heap_size = jerry_heap_size;

  if (heap_size > UINT32_MAX) heap_size = UINT32_MAX;

  jerry_context_size = heap_size + context_size;

#ifdef _WIN32
  jerry_context = VirtualAlloc(NULL, jerry_context_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
#else
  jerry_context = mmap(NULL, jerry_context_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

  if (jerry_context == MAP_FAILED) jerry_context = NULL;
#endif

  assert(jerry_context);

  return jerry_context_size;
}

jerry_context_t *
jerry_port_context_get(void) {
  return jerry_context;
}

void
jerry_port_context_free(void) {
#ifdef _WIN32
  VirtualFree(jerry_context, jerry_context_size, MEM_RELEASE);
#else
  munmap(jerry_context, jerry_context_size);
#endif
}

void
jerry_port_init(void) {}

void
jerry_port_fatal(jerry_fatal_code_t code) {
  abort();
}

void
jerry_port_log(const char *message) {
  fputs(message, stderr);
}

int32_t
jerry_port_local_tza(double ms) {
  return ms;
}

double
jerry_port_current_time(void) {
  int err;

  uv_timeval64_t tv;
  err = uv_gettimeofday(&tv);
  assert(err == 0);

  return ((double) tv.tv_sec) * 1000.0 + ((double) tv.tv_usec) / 1000.0;
}

jerry_char_t *
jerry_port_path_normalize(const jerry_char_t *path, jerry_size_t len) {
  int err;

  (void) len;

  uv_fs_t req;
  err = uv_fs_realpath(NULL, &req, (const char *) path, NULL);
  assert(err == 0);

  jerry_char_t *result = (jerry_char_t *) strdup(req.ptr);

  uv_fs_req_cleanup(&req);

  return result;
}

void
jerry_port_path_free(jerry_char_t *path) {
  free(path);
}

jerry_size_t
jerry_port_path_base(const jerry_char_t *path) {
  int err;

  size_t dirname;
  err = path_dirname((const char *) path, &dirname, path_behavior_system);
  assert(err == 0);

  return dirname + 1;
}

jerry_char_t *
jerry_port_source_read(const char *path, jerry_size_t *len) {
  return NULL;
}

void
jerry_port_source_free(uint8_t *buffer) {
  free(buffer);
}

static inline js_env_scope_t
js__enter(js_env_t *env) {
  js_env_scope_t previous = {jerry_context, jerry_context_size};

  jerry_context = env->context;
  jerry_context_size = env->context_size;

  return previous;
}

static inline void
js__exit(js_env_scope_t previous) {
  jerry_context = previous.context;
  jerry_context_size = previous.context_size;
}

// JerryScript encodes the integer 0 as a zero value, so values are offset by
// one to keep it from being mistaken for `NULL`, which in turn stands in for
// `undefined` wherever a value is optional.

static inline jerry_value_t
js__value_from_abi(const js_value_t *value) {
  if (value == NULL) return jerry_undefined();

  return (jerry_value_t) ((uintptr_t) value - 1);
}

static inline js_value_t *
js__value_to_abi(jerry_value_t value) {
  return (js_value_t *) ((uintptr_t) value + 1);
}

static const char *js__platform_identifier = "jerryscript";

static const char *js__platform_version = JS_STRING(JERRY_API_MAJOR_VERSION) "." JS_STRING(JERRY_API_MINOR_VERSION) "." JS_STRING(JERRY_API_PATCH_VERSION);

int
js_create_platform(uv_loop_t *loop, const js_platform_options_t *options, js_platform_t **result) {
  js_platform_t *platform = malloc(sizeof(js_platform_t));

  platform->loop = loop;

  *result = platform;

  return 0;
}

int
js_destroy_platform(js_platform_t *platform) {
  free(platform);

  return 0;
}

int
js_get_platform_identifier(js_platform_t *platform, const char **result) {
  *result = js__platform_identifier;

  return 0;
}

int
js_get_platform_version(js_platform_t *platform, const char **result) {
  *result = js__platform_version;

  return 0;
}

int
js_get_platform_limits(js_platform_t *platform, js_platform_limits_t *result) {
  result->arraybuffer_length = UINT32_MAX;
  result->string_length = INT32_MAX;

  return 0;
}

int
js_get_platform_loop(js_platform_t *platform, uv_loop_t **result) {
  *result = platform->loop;

  return 0;
}

static inline void
js__uncaught_exception(js_env_t *env, jerry_value_t exception) {
  assert(env->exception == 0);

  int err;

  if (jerry_value_is_abort(exception)) {
    jerry_value_free(exception);

    env->terminating = false;

    return;
  }

  jerry_value_t value = jerry_exception_value(exception, true);

  if (env->callbacks.uncaught_exception) {
    js_handle_scope_t *scope;
    err = js_open_handle_scope(env, &scope);
    assert(err == 0);

    env->callbacks.uncaught_exception(
      env,
      js__value_to_abi(value),
      env->callbacks.uncaught_exception_data
    );

    err = js_close_handle_scope(env, scope);
    assert(err == 0);

    jerry_value_free(value);
  } else {
    env->exception = jerry_throw_value(value, true);
  }
}

// Swaps the continuation snapshot without touching reference counts, so the
// caller keeps ownership of both values. This is also safe while the engine is
// collecting garbage.
static inline jerry_value_t
js__swap_continuation_snapshot(js_env_t *env, jerry_value_t snapshot) {
  jerry_value_t previous = env->continuation;

  env->continuation = snapshot;

  return previous;
}

static inline void
js__free_promise_rejection(js_promise_rejection_t *rejection) {
  jerry_value_free(rejection->promise);
  jerry_value_free(rejection->reason);
  jerry_value_free(rejection->continuation);

  free(rejection);
}

static inline void
js__unhandled_rejection(js_env_t *env, js_promise_rejection_t *rejection) {
  assert(env->exception == 0);

  int err;

  if (env->callbacks.unhandled_rejection) {
    js_handle_scope_t *scope;
    err = js_open_handle_scope(env, &scope);
    assert(err == 0);

    jerry_value_t previous = js__swap_continuation_snapshot(env, rejection->continuation);

    env->callbacks.unhandled_rejection(
      env,
      js__value_to_abi(rejection->reason),
      js__value_to_abi(rejection->promise),
      env->callbacks.unhandled_rejection_data
    );

    js__swap_continuation_snapshot(env, previous);

    err = js_close_handle_scope(env, scope);
    assert(err == 0);
  }
}

static inline void
js__stack_emptied(js_env_t *env) {
  if (env->callbacks.stack_emptied == NULL || env->terminating) return;

  env->callbacks.stack_emptied(env, env->callbacks.stack_emptied_data);
}

static inline void
js__run_microtasks(js_env_t *env) {
  int err;

  // Terminating execution skips the checkpoint, leaving the microtasks queued.
  if (env->terminating) return;

  env->depth++;

  jerry_value_t value;

  for (;;) {
    js_handle_scope_t *scope;
    err = js_open_handle_scope(env, &scope);
    assert(err == 0);

    value = jerry_run_jobs();

    err = js_close_handle_scope(env, scope);
    assert(err == 0);

    if (jerry_value_is_exception(value)) {
      js__uncaught_exception(env, value);
    } else {
      break;
    }
  }

  jerry_value_free(value);

  js_promise_rejection_t *next = env->promise_rejections;
  js_promise_rejection_t *prev;

  env->promise_rejections = NULL;

  while (next) {
    if (env->exception) {
      // An exception thrown by a handler is left pending, so the rejections
      // not yet reported are left for a later checkpoint.
      js_promise_rejection_t **tail = &env->promise_rejections;

      while (*tail) {
        tail = &(*tail)->next;
      }

      *tail = next;

      break;
    }

    js__unhandled_rejection(env, next);

    prev = next;
    next = next->next;

    js__free_promise_rejection(prev);

    js__run_microtasks(env);
  }

  env->depth--;

  if (env->depth == 0) js__stack_emptied(env);
}

static inline int
js__error(js_env_t *env) {
  return env->exception ? js_pending_exception : js_uncaught_exception;
}

// Runs a finalize callback in the empty continuation snapshot, as the snapshot
// that happens to be current when the engine collects an object is unrelated
// to it.
static inline void
js__finalize(js_env_t *env, js_finalize_cb cb, void *data, void *hint) {
  jerry_value_t previous = js__swap_continuation_snapshot(env, jerry_undefined());

  cb(env, data, hint);

  js__swap_continuation_snapshot(env, previous);
}

static inline js_arraybuffer_header_t *
js__arraybuffer_header(void *buffer) {
  return (js_arraybuffer_header_t *) ((char *) buffer - sizeof(js_arraybuffer_header_t));
}

static uint8_t *
js__on_arraybuffer_allocate(jerry_arraybuffer_type_t type, uint32_t len, void **data, void *opaque) {
  js_arraybuffer_header_t *header = malloc(sizeof(js_arraybuffer_header_t) + len);

  if (header == NULL) return NULL;

  header->references = 1;
  header->len = len;

  return header->data;
}

static void
js__release_arraybuffer_header(uint8_t *buffer) {
  js_arraybuffer_header_t *header = js__arraybuffer_header(buffer);

  if (--header->references == 0) {
    free(header);
  }
}

static void
js__release_backing_store(js_env_t *env, js_arraybuffer_backing_store_t *backing_store) {
  if (--backing_store->references > 0) return;

  if (backing_store->external) {
    if (backing_store->finalize_cb) {
      js__finalize(env, backing_store->finalize_cb, backing_store->data, backing_store->finalize_hint);
    }
  } else if (backing_store->data) {
    js__release_arraybuffer_header(backing_store->data);
  }

  free(backing_store);
}

static void
js__on_arraybuffer_free(jerry_arraybuffer_type_t type, uint8_t *buffer, uint32_t len, void *data, void *opaque) {
  js_arraybuffer_attachment_t *attachment = data;

  if (attachment == NULL) {
    js__release_arraybuffer_header(buffer);

    return;
  }

  js_env_t *env = opaque;

  switch (attachment->type) {
  case js_arraybuffer_finalizer: {
    js_finalizer_t *finalizer = &attachment->finalizer;

    if (finalizer->cb) js__finalize(finalizer->env, finalizer->cb, finalizer->data, finalizer->hint);

    break;
  }

  case js_arraybuffer_backing_store:
    js__release_backing_store(env, attachment->backing_store);
    break;
  }

  free(attachment);
}

static void
js__on_promise_event(jerry_promise_event_type_t event_type, const jerry_value_t promise, const jerry_value_t reason, void *opaque) {
  int err;

  js_env_t *env = opaque;

  if (env->callbacks.unhandled_rejection == NULL) return;

  if (event_type == JERRY_PROMISE_EVENT_REJECT_WITHOUT_HANDLER) {
    js_promise_rejection_t *node = malloc(sizeof(js_promise_rejection_t));

    node->promise = jerry_value_copy(promise);
    node->reason = jerry_value_copy(reason);
    node->continuation = jerry_value_copy(env->continuation);

    node->next = env->promise_rejections;

    env->promise_rejections = node;
  } else if (event_type == JERRY_PROMISE_EVENT_CATCH_HANDLER_ADDED) {
    js_promise_rejection_t *next = env->promise_rejections;
    js_promise_rejection_t *prev = NULL;

    while (next) {
      if (next->promise == promise) {
        if (prev) prev->next = next->next;
        else env->promise_rejections = next->next;

        return js__free_promise_rejection(next);
      }

      prev = next;
      next = next->next;
    }
  }
}

static void
js__on_module_import_meta(const jerry_value_t handle, const jerry_value_t meta, void *opaque);

static jerry_value_t
js__on_module_import(const jerry_value_t specifier, const jerry_value_t user_value, void *opaque);

static void
js__on_prepare(uv_prepare_t *handle) {
  // Nothing is queued on the loop's behalf, so there is nothing to run before
  // it blocks.
}

static void
js__on_check(uv_check_t *handle) {
  // Nothing is queued on the loop's behalf, so there is nothing to settle once
  // it has polled. Were a macrotask queue ever added, its liveness would have
  // to be held as work is queued rather than settled from here: the loop runs
  // timers after the check phase, so what their callbacks queue cannot be
  // observed from a check callback.
}

static void
js__release_handle(js_env_t *env) {
  if (--env->active_handles == 0) {
    js__enter(env);

    jerry_value_free(env->exception);

    jerry_cleanup();

    free(env);
  }
}

static void
js__on_handle_close(uv_handle_t *handle) {
  js__release_handle((js_env_t *) handle->data);
}

static void
js__finalize_objects(js_env_t *env);

static void
js__threadsafe_function_close(js_threadsafe_function_t *function);

static void
js__close_env(js_env_t *env) {
  env->closing = true;

  js__enter(env);

  js__finalize_objects(env);

  js_promise_rejection_t *rejection = env->promise_rejections;

  while (rejection) {
    js_promise_rejection_t *next = rejection->next;

    js__free_promise_rejection(rejection);

    rejection = next;
  }

  intrusive_list_for_each(next, &env->deferreds) {
    js_deferred_t *deferred = intrusive_entry(next, js_deferred_t, list);

    intrusive_list_remove(&env->deferreds, &deferred->list);

    jerry_value_free(deferred->promise);

    free(deferred);
  }

  intrusive_list_for_each(next, &env->threadsafe_functions) {
    js__threadsafe_function_close(intrusive_entry(next, js_threadsafe_function_t, list));
  }

  jerry_value_free(env->realm);
  jerry_value_free(env->bindings);

  while (env->continuation_scope) {
    js_close_continuation_scope(env, env->continuation_scope);
  }

  jerry_value_free(env->continuation);
  jerry_value_free(env->default_module_id);

  uv_close((uv_handle_t *) &env->prepare, js__on_handle_close);
  uv_close((uv_handle_t *) &env->check, js__on_handle_close);
  uv_close((uv_handle_t *) &env->teardown, js__on_handle_close);
}

static void
js__on_teardown(uv_async_t *handle) {
  js_env_t *env = (js_env_t *) handle->data;

  if (env->refs == 0) js__close_env(env);
}

int
js_create_env(uv_loop_t *loop, js_platform_t *platform, const js_env_options_t *options, js_env_t **result) {
  int err;

  if (options && options->memory_limit) {
    jerry_heap_size = options->memory_limit;
  } else {
    uint64_t constrained_memory = uv_get_constrained_memory();
    uint64_t total_memory = uv_get_total_memory();

    if (constrained_memory > 0 && constrained_memory < total_memory) {
      total_memory = constrained_memory;
    }

    if (total_memory > 0) {
      jerry_heap_size = total_memory;
    } else {
      jerry_heap_size = 8 * 1024 * 1024;
    }
  }

  js_env_t *env = malloc(sizeof(js_env_t));

  jerry_init(JERRY_INIT_EMPTY);

  env->context = jerry_context;
  env->context_size = jerry_context_size;

  jerry_arraybuffer_allocator(js__on_arraybuffer_allocate, js__on_arraybuffer_free, env);

  // Buffers kept in the engine heap cannot outlive the environment, which the
  // memory behind a backing store must be able to.
  jerry_arraybuffer_heap_allocation_limit(0);

  jerry_promise_on_event(JERRY_PROMISE_EVENT_FILTER_ERROR, js__on_promise_event, env);

  jerry_module_on_import_meta(js__on_module_import_meta, env);

  jerry_module_on_import(js__on_module_import, env);

  env->loop = loop;
  env->active_handles = 3;

  env->platform = platform;
  env->scope = NULL;

  env->refs = 0;
  env->depth = 0;

  env->realm = jerry_current_realm();
  env->bindings = jerry_object();
  env->exception = 0;
  env->continuation = jerry_undefined();
  env->continuation_scope = NULL;

  env->external_memory = 0;

  env->destroying = false;
  env->closing = false;
  env->terminating = false;

  env->promise_rejections = NULL;

  intrusive_list_init(&env->deferreds);
  intrusive_list_init(&env->threadsafe_functions);
  intrusive_list_init(&env->teardown_queue.tasks);

  env->callbacks.uncaught_exception = NULL;
  env->callbacks.uncaught_exception_data = NULL;

  env->callbacks.unhandled_rejection = NULL;
  env->callbacks.unhandled_rejection_data = NULL;

  env->callbacks.stack_emptied = NULL;
  env->callbacks.stack_emptied_data = NULL;

  env->callbacks.dynamic_import = NULL;
  env->callbacks.dynamic_import_data = NULL;

  env->default_module_id = 0;

  err = uv_prepare_init(loop, &env->prepare);
  assert(err == 0);

  err = uv_prepare_start(&env->prepare, js__on_prepare);
  assert(err == 0);

  env->prepare.data = (void *) env;

  // Neither handle should keep the loop alive; there is nothing queued on the
  // loop's behalf for them to hold it open for.
  uv_unref((uv_handle_t *) &env->prepare);

  err = uv_check_init(loop, &env->check);
  assert(err == 0);

  err = uv_check_start(&env->check, js__on_check);
  assert(err == 0);

  env->check.data = (void *) env;

  uv_unref((uv_handle_t *) &env->check);

  err = uv_async_init(loop, &env->teardown, js__on_teardown);
  assert(err == 0);

  env->teardown.data = (void *) env;

  uv_unref((uv_handle_t *) &env->teardown);

  *result = env;

  return 0;
}

int
js_destroy_env(js_env_t *env) {
  env->destroying = true;

  intrusive_list_for_each(next, &env->teardown_queue.tasks) {
    js_teardown_task_t *task = intrusive_entry(next, js_teardown_task_t, list);

    if (task->type == js_deferred_teardown) {
      task->deferred.cb(&task->deferred.handle, task->data);
    } else {
      task->immediate.cb(task->data);

      intrusive_list_remove(&env->teardown_queue.tasks, &task->list);

      free(task);
    }
  }

  if (env->refs == 0) {
    js__close_env(env);
  } else {
    uv_ref((uv_handle_t *) &env->teardown);
  }

  return 0;
}

int
js_create_snapshot(uv_loop_t *loop, js_platform_t *platform, const js_snapshot_options_t *options, js_env_t **result) {
  return js_unsupported;
}

int
js_take_snapshot(js_env_t *env, const void **data, size_t *len, js_snapshot_t **result) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

int
js_release_snapshot(js_snapshot_t *snapshot) {
  return -1;
}

int
js_create_external_references(js_external_references_t **result) {
  return js_unsupported;
}

int
js_add_external_reference(js_external_references_t *references, const void *address) {
  return js_unsupported;
}

int
js_get_external_references(js_external_references_t *references, const intptr_t **data, size_t *len) {
  return js_unsupported;
}

int
js_destroy_external_references(js_external_references_t *references) {
  return js_unsupported;
}

int
js_create_rebind_handlers(js_rebind_handlers_t **result) {
  return js_unsupported;
}

int
js_add_rebind_handler(js_rebind_handlers_t *handlers, js_rebind_cb cb, void *data) {
  return js_unsupported;
}

int
js_destroy_rebind_handlers(js_rebind_handlers_t *handlers) {
  return js_unsupported;
}

int
js_on_uncaught_exception(js_env_t *env, js_uncaught_exception_cb cb, void *data) {
  env->callbacks.uncaught_exception = cb;
  env->callbacks.uncaught_exception_data = data;

  return 0;
}

int
js_on_unhandled_rejection(js_env_t *env, js_unhandled_rejection_cb cb, void *data) {
  env->callbacks.unhandled_rejection = cb;
  env->callbacks.unhandled_rejection_data = data;

  return 0;
}

int
js_on_stack_emptied(js_env_t *env, js_stack_emptied_cb cb, void *data) {
  env->callbacks.stack_emptied = cb;
  env->callbacks.stack_emptied_data = data;

  return 0;
}

int
js_on_dynamic_import(js_env_t *env, js_dynamic_import_cb cb, void *data) {
  env->callbacks.dynamic_import = cb;
  env->callbacks.dynamic_import_data = data;

  return 0;
}

int
js_get_env_loop(js_env_t *env, uv_loop_t **result) {
  *result = env->loop;

  return 0;
}

int
js_get_env_platform(js_env_t *env, js_platform_t **result) {
  *result = env->platform;

  return 0;
}

int
js_open_handle_scope(js_env_t *env, js_handle_scope_t **result) {
  // Allow continuing even with a pending exception

  js_handle_scope_t *scope = malloc(sizeof(js_handle_scope_t));

  scope->parent = env->scope;
  scope->values = NULL;
  scope->len = 0;
  scope->capacity = 0;

  env->scope = scope;

  *result = scope;

  return 0;
}

int
js_close_handle_scope(js_env_t *env, js_handle_scope_t *scope) {
  // Allow continuing even with a pending exception

  js__enter(env);

  for (size_t i = 0; i < scope->len; i++) {
    jerry_value_free(scope->values[i]);
  }

  env->scope = scope->parent;

  if (scope->values) free(scope->values);

  free(scope);

  return 0;
}

int
js_open_escapable_handle_scope(js_env_t *env, js_escapable_handle_scope_t **result) {
  return js_open_handle_scope(env, (js_handle_scope_t **) result);
}

int
js_close_escapable_handle_scope(js_env_t *env, js_escapable_handle_scope_t *scope) {
  return js_close_handle_scope(env, (js_handle_scope_t *) scope);
}

static inline void
js__attach_to_handle_scope(js_env_t *env, js_handle_scope_t *scope, js_value_t *value) {
  assert(scope);

  if (scope->len >= scope->capacity) {
    if (scope->capacity) scope->capacity *= 2;
    else scope->capacity = 4;

    scope->values = realloc(scope->values, scope->capacity * sizeof(jerry_value_t));
  }

  scope->values[scope->len++] = js__value_from_abi(value);
}

int
js_escape_handle(js_env_t *env, js_escapable_handle_scope_t *scope, js_value_t *escapee, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t value = jerry_value_copy(js__value_from_abi(escapee));

  *result = js__value_to_abi(value);

  js__attach_to_handle_scope(env, scope->parent, *result);

  return 0;
}

int
js_create_context(js_env_t *env, js_context_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  js_context_t *context = malloc(sizeof(js_context_t));

  context->realm = jerry_realm();
  context->previous = 0;

  *result = context;

  return 0;
}

int
js_destroy_context(js_env_t *env, js_context_t *context) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_free(context->realm);

  free(context);

  return 0;
}

int
js_enter_context(js_env_t *env, js_context_t *context) {
  // Allow continuing even with a pending exception

  js__enter(env);

  context->previous = env->realm;

  env->realm = context->realm;

  jerry_set_realm(context->realm);

  return 0;
}

int
js_exit_context(js_env_t *env, js_context_t *context) {
  // Allow continuing even with a pending exception

  js__enter(env);

  env->realm = context->previous;

  context->previous = 0;

  jerry_set_realm(env->realm);

  return 0;
}

int
js_get_bindings(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  *result = js__value_to_abi(env->bindings);

  return 0;
}

// Returns the identifier shared by all compilation units that do not carry one
// of their own, such as scripts run with `js_run_script()`. The identifier is
// created lazily and remains stable for the lifetime of the environment.
static jerry_value_t
js__default_module_id(js_env_t *env) {
  if (env->default_module_id == 0) {
    jerry_value_t description = jerry_undefined();

    env->default_module_id = jerry_symbol_with_description(description);

    jerry_value_free(description);
  }

  return env->default_module_id;
}

typedef struct {
  js_dynamic_import_cb cb;
  void *data;
} js_dynamic_import_handler_t;

static void
js__on_dynamic_import_handler_finalize(void *data, struct jerry_object_native_info_t *info) {
  free(data);
}

// A handler registered for a single unit, recorded as a native pointer on the
// user value the unit carries. The user value is reachable from the unit and
// from nowhere else, so the handler lives exactly as long as the unit does.
static const jerry_object_native_info_t js__dynamic_import_handler = {
  .free_cb = js__on_dynamic_import_handler_finalize,
};

// Builds the value associated with a compilation unit and handed back as the
// referrer of any dynamic import() it initiates. JerryScript only carries a
// single user value per unit, so we pack both the referrer name and its
// identifier into a two-element array.
static jerry_value_t
js__module_user_value(jerry_value_t name, jerry_value_t id) {
  jerry_value_t user_value = jerry_array(2);

  jerry_value_free(jerry_object_set_index(user_value, 0, name));
  jerry_value_free(jerry_object_set_index(user_value, 1, id));

  return user_value;
}

static int
js__on_dynamic_import(js_env_t *env, jerry_value_t user_value, js_dynamic_import_cb cb, void *data, const char *unsupported) {
  int err;

  // Only a unit parsed by this library carries a user value to record against,
  // and only one with an identifier of its own can be told apart from the rest.
  // Scripts run with `js_run_script()` share the default identifier, so a
  // handler recorded against one would answer for more than it was meant to.

  if (!jerry_value_is_array(user_value) || jerry_array_length(user_value) != 2) {
    err = js_throw_error(env, NULL, unsupported);
    assert(err == 0);

    return js__error(env);
  }

  jerry_value_t id = jerry_object_get_index(user_value, 1);

  bool shared = jerry_value_is_true(jerry_binary_op(JERRY_BIN_OP_STRICT_EQUAL, id, js__default_module_id(env)));

  jerry_value_free(id);

  if (shared) {
    err = js_throw_error(env, NULL, unsupported);
    assert(err == 0);

    return js__error(env);
  }

  // A handler is write-once, so that a unit cannot be taken over by whoever
  // reaches it second.

  if (jerry_object_get_native_ptr(user_value, &js__dynamic_import_handler) != NULL) {
    err = js_throw_error(env, NULL, "Dynamic import handler has already been registered");
    assert(err == 0);

    return js__error(env);
  }

  js_dynamic_import_handler_t *handler = malloc(sizeof(js_dynamic_import_handler_t));

  handler->cb = cb;
  handler->data = data;

  jerry_object_set_native_ptr(user_value, &js__dynamic_import_handler, handler);

  return 0;
}

int
js_on_script_dynamic_import(js_env_t *env, js_script_t *script, js_dynamic_import_cb cb, void *data) {
  if (env->exception) return js__error(env);

  js__enter(env);

  return js__on_dynamic_import(env, script->user_value, cb, data, "Cannot register a dynamic import handler for a script without source");
}

int
js_on_module_dynamic_import(js_env_t *env, js_module_t *module, js_dynamic_import_cb cb, void *data) {
  if (env->exception) return js__error(env);

  js__enter(env);

  // Synthetic modules have no source and so can never be the referrer of a
  // dynamic import().

  return js__on_dynamic_import(env, module->user_value, cb, data, "Cannot register a dynamic import handler for a synthetic module");
}

int
js_on_function_dynamic_import(js_env_t *env, js_value_t *function, js_dynamic_import_cb cb, void *data) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t user_value = jerry_source_user_value(js__value_from_abi(function));

  int err = js__on_dynamic_import(env, user_value, cb, data, "Cannot register a dynamic import handler for a function without source");

  jerry_value_free(user_value);

  return err;
}

int
js_run_script(js_env_t *env, const char *file, size_t len, int offset, js_value_t *source, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  if (len == (size_t) -1) len = strlen(file);

  if (len > UINT32_MAX) {
    err = js_throw_range_error(env, NULL, "String allocation failed");
    assert(err == 0);

    return js__error(env);
  }

  jerry_value_t source_name = jerry_string((const jerry_char_t *) file, len, JERRY_ENCODING_UTF8);

  // Scripts do not carry an identifier of their own and are attributed to the
  // environment's shared default identifier.
  jerry_value_t user_value = js__module_user_value(source_name, js__default_module_id(env));

  jerry_parse_options_t options = {
    .options = JERRY_PARSE_HAS_SOURCE_NAME | JERRY_PARSE_HAS_START | JERRY_PARSE_HAS_USER_VALUE,
    .source_name = source_name,
    .start_line = 1,
    .start_column = offset,
    .user_value = user_value,
  };

  jerry_value_t parsed = jerry_parse_value(js__value_from_abi(source), &options);

  jerry_value_free(user_value);
  jerry_value_free(source_name);

  if (jerry_value_is_exception(parsed)) {
    if (env->depth) {
      env->exception = parsed;
    } else {
      js__uncaught_exception(env, parsed);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  env->depth++;

  jerry_value_t value = jerry_run(parsed);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  jerry_value_free(parsed);

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(value);
  else {
    *result = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

// Parses a script against the currently entered realm, carrying the given
// identifier as its user value so it can be recovered as the referrer of any
// dynamic import(). JerryScript bakes the active realm into the parsed
// bytecode, so the parse must be repeated whenever the script is run in a
// realm other than the one it was prepared in.
static jerry_value_t
js__parse_script(js_env_t *env, jerry_value_t source, const char *file, size_t len, int offset, jerry_value_t user_value) {
  jerry_value_t source_name = jerry_string((const jerry_char_t *) file, len, JERRY_ENCODING_UTF8);

  jerry_parse_options_t options = {
    .options = JERRY_PARSE_HAS_SOURCE_NAME | JERRY_PARSE_HAS_START | JERRY_PARSE_HAS_USER_VALUE,
    .source_name = source_name,
    .start_line = 1,
    .start_column = offset,
    .user_value = user_value,
  };

  jerry_value_t parsed = jerry_parse_value(source, &options);

  jerry_value_free(source_name);

  return parsed;
}

int
js_prepare_script(js_env_t *env, const char *file, size_t len, int offset, js_value_t *source, js_script_t **result) {
  return js_prepare_script_with_code_cache(env, file, len, offset, source, NULL, 0, NULL, result);
}

int
js_prepare_script_with_code_cache(js_env_t *env, const char *file, size_t len, int offset, js_value_t *source, const void *cached_data, size_t cached_data_len, bool *cache_rejected, js_script_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  if (cache_rejected) *cache_rejected = false;

  if (len == (size_t) -1) len = strlen(file);

  if (len > UINT32_MAX) {
    err = js_throw_range_error(env, NULL, "String allocation failed");
    assert(err == 0);

    return js__error(env);
  }

  jerry_value_t source_name = jerry_string((const jerry_char_t *) file, len, JERRY_ENCODING_UTF8);

  // Mint a unique identifier for the script so it can be recovered as the
  // referrer of any dynamic import().
  jerry_value_t id = jerry_symbol_with_description(source_name);

  // Retain the source so the script can be parsed again should it later be run
  // in a realm other than the one it is prepared in, along with the user value
  // it is parsed with, so that a handler recorded against it survives.
  jerry_value_t script_source = jerry_value_copy(js__value_from_abi(source));

  jerry_value_t user_value = js__module_user_value(source_name, id);

  jerry_value_t handle;

  bool snapshot = false;

  if (cached_data != NULL) {
    // Reuse the [name, id] user value so the identifier re-establishes exactly
    // as on the non-cached path. The snapshot carries no identifier of its own.
    jerry_exec_snapshot_option_values_t options = {
      .source_name = source_name,
      .user_value = user_value,
    };

    handle = jerry_exec_snapshot(
      (const uint32_t *) cached_data,
      cached_data_len,
      0,
      JERRY_SNAPSHOT_EXEC_COPY_DATA | JERRY_SNAPSHOT_EXEC_LOAD_AS_FUNCTION | JERRY_SNAPSHOT_EXEC_HAS_SOURCE_NAME | JERRY_SNAPSHOT_EXEC_HAS_USER_VALUE,
      &options
    );

    if (jerry_value_is_exception(handle)) {
      jerry_value_free(handle);

      if (cache_rejected) *cache_rejected = true;

      cached_data = NULL;
    } else {
      snapshot = true;
    }
  }

  if (cached_data == NULL) {
    handle = js__parse_script(env, script_source, file, len, offset, user_value);

    if (jerry_value_is_exception(handle)) {
      jerry_value_free(source_name);
      jerry_value_free(id);
      jerry_value_free(user_value);
      jerry_value_free(script_source);

      if (env->depth) {
        env->exception = handle;
      } else {
        js__uncaught_exception(env, handle);

        js__stack_emptied(env);
      }

      return js__error(env);
    }
  }

  jerry_value_free(source_name);

  js_script_t *script = malloc(sizeof(js_script_t));

  script->env = env;
  script->offset = offset;
  script->source = script_source;
  script->realm = jerry_current_realm();
  script->handle = handle;
  script->id = id;
  script->user_value = user_value;
  script->snapshot = snapshot;

  script->name_len = len;
  script->name = malloc(len + 1);
  script->name[len] = '\0';

  memcpy(script->name, file, len);

  *result = script;

  return 0;
}

// Takes ownership of a snapshot buffer allocated with `malloc()`.
static int
js__create_code_cache(void *buffer, size_t size, const void **data, size_t *len, js_code_cache_t **result) {
  js_code_cache_t *cache = malloc(sizeof(js_code_cache_t));

  cache->data = buffer;

  *data = buffer;
  *len = size;

  *result = cache;

  return 0;
}

int
js_release_code_cache(js_code_cache_t *cache) {
  free(cache->data);
  free(cache);

  return 0;
}

int
js_create_script_code_cache(js_env_t *env, js_script_t *script, const void **data, size_t *len, js_code_cache_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  // Size the snapshot buffer generously relative to the source, then grow and
  // retry on overflow. jerry_generate_snapshot() writes into a caller-provided
  // buffer and reports "buffer too small" as a RANGE exception; there is no way
  // to query the required size up front.
  jerry_size_t source_size = jerry_string_size(script->source, JERRY_ENCODING_UTF8);

  size_t capacity = source_size * 8;

  if (capacity < 4096) capacity = 4096;

  // Round up to a whole number of 32-bit words, as required by the snapshot API.
  capacity = (capacity + sizeof(uint32_t) - 1) & ~(sizeof(uint32_t) - 1);

  // Cap the growth so a source that genuinely cannot be snapshotted (e.g. one
  // using tagged template literals) surfaces its error instead of looping.
  const size_t max_capacity = 256 * 1024 * 1024;

  uint32_t *buffer = malloc(capacity);

  jerry_value_t rc = jerry_generate_snapshot(script->handle, 0, buffer, capacity);

  while (jerry_value_is_exception(rc) && capacity < max_capacity) {
    jerry_value_free(rc);

    capacity *= 2;

    buffer = realloc(buffer, capacity);

    rc = jerry_generate_snapshot(script->handle, 0, buffer, capacity);
  }

  if (jerry_value_is_exception(rc)) {
    free(buffer);

    if (env->depth) {
      env->exception = rc;
    } else {
      js__uncaught_exception(env, rc);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  size_t size = (size_t) jerry_value_as_number(rc);

  jerry_value_free(rc);

  return js__create_code_cache(realloc(buffer, size), size, data, len, result);
}

int
js_run_prepared_script(js_env_t *env, js_script_t *script, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t realm = jerry_current_realm();

  // The parsed bytecode is bound to the realm the script was prepared in. When
  // run in that same realm the prepared handle can be reused as-is; otherwise
  // it must be parsed again to bind it to the currently entered realm.
  bool reparsed = realm != script->realm;

  jerry_value_t handle =
    reparsed
      ? js__parse_script(env, script->source, script->name, script->name_len, script->offset, script->user_value)
      : script->handle;

  jerry_value_free(realm);

  if (reparsed && jerry_value_is_exception(handle)) {
    if (env->depth) {
      env->exception = handle;
    } else {
      js__uncaught_exception(env, handle);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  env->depth++;

  jerry_value_t value;

  // A cache-backed script is a function that must be called; a parsed script
  // (including any reparse for a foreign realm) is run. Both execute the script
  // body against the currently entered realm.
  if (!reparsed && script->snapshot) {
    jerry_value_t receiver = jerry_undefined();

    value = jerry_call(handle, receiver, NULL, 0);

    jerry_value_free(receiver);
  } else {
    value = jerry_run(handle);
  }

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (reparsed) jerry_value_free(handle);

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(value);
  else {
    *result = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

int
js_delete_script(js_env_t *env, js_script_t *script) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_free(script->handle);
  jerry_value_free(script->source);
  jerry_value_free(script->realm);
  jerry_value_free(script->id);
  jerry_value_free(script->user_value);

  free(script->name);
  free(script);

  return 0;
}

int
js_get_script_name(js_env_t *env, js_script_t *script, const char **result) {
  // Allow continuing even with a pending exception

  *result = script->name;

  return 0;
}

int
js_get_script_id(js_env_t *env, js_script_t *script, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_value_copy(script->id));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_get_script_by_id(js_env_t *env, js_value_t *id, js_script_t **result) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

static const jerry_object_native_info_t js__module = {};

static void
js__on_module_import_meta(const jerry_value_t handle, const jerry_value_t meta, void *opaque) {
  int err;

  js_module_t *module = jerry_object_get_native_ptr(handle, &js__module);

  js_env_t *env = module->env;

  if (module->meta) {
    js_env_scope_t previous = js__enter(env);

    js_handle_scope_t *scope;
    err = js_open_handle_scope(env, &scope);
    assert(err == 0);

    module->meta(env, module, js__value_to_abi(meta), module->meta_data);

    err = js_close_handle_scope(env, scope);
    assert(err == 0);

    js__exit(previous);
  }
}

static jerry_value_t
js__on_module_import(const jerry_value_t specifier, const jerry_value_t user_value, void *opaque) {
  int err;

  js_env_t *env = opaque;

  jerry_value_t assertions = jerry_null();

  // Recover the referrer name and identifier carried by the user value, along
  // with the handler registered for the unit if it has one of its own. Units
  // compiled by this library always carry a two-element array, but fall back
  // gracefully should the user value originate elsewhere.

  jerry_value_t referrer;
  jerry_value_t id;

  js_dynamic_import_cb cb = env->callbacks.dynamic_import;
  void *cb_data = env->callbacks.dynamic_import_data;

  if (jerry_value_is_array(user_value) && jerry_array_length(user_value) == 2) {
    referrer = jerry_object_get_index(user_value, 0);
    id = jerry_object_get_index(user_value, 1);

    js_dynamic_import_handler_t *handler = jerry_object_get_native_ptr(user_value, &js__dynamic_import_handler);

    if (handler != NULL) {
      cb = handler->cb;
      cb_data = handler->data;
    }
  } else {
    referrer = jerry_value_copy(user_value);
    id = jerry_value_copy(js__default_module_id(env));
  }

  // A unit with a handler of its own may import even when the environment has
  // none, which is the point of registering one.

  if (cb == NULL) {
    jerry_value_free(referrer);
    jerry_value_free(id);
    jerry_value_free(assertions);

    return jerry_throw_sz(JERRY_ERROR_COMMON, "Dynamic import() is not supported");
  }

  js_env_scope_t previous = js__enter(env);

  js_handle_scope_t *scope;
  err = js_open_handle_scope(env, &scope);
  assert(err == 0);

  js_value_t *module = cb(
    env,
    js__value_to_abi(specifier),
    js__value_to_abi(assertions),
    js__value_to_abi(referrer),
    js__value_to_abi(id),
    cb_data
  );

  jerry_value_t value;

  if (env->exception) {
    value = env->exception;

    env->exception = 0;
  } else {
    value = jerry_value_copy(js__value_from_abi(module));
  }

  err = js_close_handle_scope(env, scope);
  assert(err == 0);

  jerry_value_free(referrer);
  jerry_value_free(id);
  jerry_value_free(assertions);

  js__exit(previous);

  return value;
}

int
js_create_module(js_env_t *env, const char *name, size_t len, int offset, js_value_t *source, js_module_meta_cb cb, void *data, js_module_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  if (len == (size_t) -1) len = strlen(name);

  if (len > UINT32_MAX) {
    err = js_throw_range_error(env, NULL, "String allocation failed");
    assert(err == 0);

    return js__error(env);
  }

  jerry_value_t source_name = jerry_string((const jerry_char_t *) name, len, JERRY_ENCODING_UTF8);

  // Mint a unique identifier for the module and carry it as the user value so
  // it can be recovered as the referrer of any dynamic import().
  jerry_value_t id = jerry_symbol_with_description(source_name);

  jerry_value_t user_value = js__module_user_value(source_name, id);

  jerry_parse_options_t options = {
    .options = JERRY_PARSE_MODULE | JERRY_PARSE_HAS_SOURCE_NAME | JERRY_PARSE_HAS_START | JERRY_PARSE_HAS_USER_VALUE,
    .source_name = source_name,
    .start_line = 1,
    .start_column = offset,
    .user_value = user_value,
  };

  jerry_value_t handle = jerry_parse_value(js__value_from_abi(source), &options);

  jerry_value_free(source_name);

  if (jerry_value_is_exception(handle)) {
    jerry_value_free(id);
    jerry_value_free(user_value);

    if (env->depth) {
      env->exception = handle;
    } else {
      js__uncaught_exception(env, handle);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  js_module_t *module = malloc(sizeof(js_module_t));

  jerry_object_set_native_ptr(handle, &js__module, module);

  module->env = env;
  module->handle = handle;
  module->id = id;
  module->user_value = user_value;
  module->meta = cb;
  module->meta_data = data;
  module->resolve = NULL;
  module->resolve_data = NULL;
  module->evaluate = NULL;
  module->evaluate_data = NULL;

  if (len == (size_t) -1) {
    module->name = strdup(name);
  } else {
    module->name = malloc(len + 1);
    module->name[len] = '\0';

    memcpy(module->name, name, len);
  }

  *result = module;

  return 0;
}

int
js_create_module_with_code_cache(js_env_t *env, const char *name, size_t len, int offset, js_value_t *source, const void *cached_data, size_t cached_data_len, bool *cache_rejected, js_module_meta_cb cb, void *data, js_module_t **result) {
  if (cache_rejected) *cache_rejected = cached_data != NULL;

  return js_create_module(env, name, len, offset, source, cb, data, result);
}

int
js_create_module_code_cache(js_env_t *env, js_module_t *module, const void **data, size_t *len, js_code_cache_t **result) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

jerry_value_t
js__on_module_evaluate(const jerry_value_t handle) {
  int err;

  js_module_t *module = jerry_object_get_native_ptr(handle, &js__module);

  js_env_t *env = module->env;

  js_env_scope_t previous = js__enter(env);

  js_handle_scope_t *scope;
  err = js_open_handle_scope(env, &scope);
  assert(err == 0);

  module->evaluate(env, module, module->evaluate_data);

  err = js_close_handle_scope(env, scope);
  assert(err == 0);

  jerry_value_t value;

  if (env->exception) {
    value = env->exception;

    env->exception = 0;
  } else {
    value = jerry_undefined();
  }

  js__exit(previous);

  return value;
}

int
js_create_synthetic_module(js_env_t *env, const char *name, size_t len, js_value_t *const export_names[], size_t names_len, js_module_evaluate_cb cb, void *data, js_module_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t *names = malloc(names_len * sizeof(jerry_value_t));

  for (size_t i = 0, n = names_len; i < n; i++) {
    names[i] = js__value_from_abi(export_names[i]);
  }

  jerry_value_t handle = jerry_native_module(js__on_module_evaluate, names, names_len);

  free(names);

  jerry_value_t source_name = jerry_string((const jerry_char_t *) name, len == (size_t) -1 ? strlen(name) : len, JERRY_ENCODING_UTF8);

  jerry_value_t id = jerry_symbol_with_description(source_name);

  jerry_value_free(source_name);

  js_module_t *module = malloc(sizeof(js_module_t));

  jerry_object_set_native_ptr(handle, &js__module, module);

  module->env = env;
  module->handle = handle;
  module->id = id;
  module->user_value = jerry_undefined();
  module->meta = NULL;
  module->meta_data = NULL;
  module->resolve = NULL;
  module->resolve_data = NULL;
  module->evaluate = cb;
  module->evaluate_data = data;

  if (len == (size_t) -1) {
    module->name = strdup(name);
  } else {
    module->name = malloc(len + 1);
    module->name[len] = '\0';

    memcpy(module->name, name, len);
  }

  *result = module;

  return 0;
}

int
js_delete_module(js_env_t *env, js_module_t *module) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_free(module->handle);
  jerry_value_free(module->id);
  jerry_value_free(module->user_value);

  free(module->name);
  free(module);

  return 0;
}

int
js_get_module_name(js_env_t *env, js_module_t *module, const char **result) {
  // Allow continuing even with a pending exception

  *result = module->name;

  return 0;
}

int
js_get_module_id(js_env_t *env, js_module_t *module, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_value_copy(module->id));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_get_module_by_id(js_env_t *env, js_value_t *id, js_module_t **result) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

int
js_get_default_module_id(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_value_copy(js__default_module_id(env)));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_get_module_namespace(js_env_t *env, js_module_t *module, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  if (jerry_module_state(module->handle) < JERRY_MODULE_STATE_LINKED) {
    err = js_throw_error(env, NULL, "Cannot get the namespace of an uninstantiated module");
    assert(err == 0);

    return js__error(env);
  }

  *result = js__value_to_abi(jerry_module_namespace(module->handle));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_set_module_export(js_env_t *env, js_module_t *module, js_value_t *name, js_value_t *value) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t exception = jerry_native_module_set(module->handle, js__value_from_abi(name), js__value_from_abi(value));

  if (jerry_value_is_exception(exception)) {
    if (env->depth) {
      env->exception = exception;
    } else {
      js__uncaught_exception(env, exception);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  jerry_value_free(exception);

  return 0;
}

static jerry_value_t
js__on_module_resolve(const jerry_value_t specifier, const jerry_value_t referrer, void *data) {
  int err;

  js_module_t *module = data;

  js_env_t *env = module->env;

  js_env_scope_t previous = js__enter(env);

  js_handle_scope_t *scope;
  err = js_open_handle_scope(env, &scope);
  assert(err == 0);

  jerry_value_t assertions = jerry_null();

  js_module_t *resolved = module->resolve(
    env,
    js__value_to_abi(specifier),
    js__value_to_abi(assertions),
    module,
    module->resolve_data
  );

  jerry_value_free(assertions);

  err = js_close_handle_scope(env, scope);
  assert(err == 0);

  jerry_value_t value;

  if (env->exception) {
    value = env->exception;

    env->exception = 0;
  } else {
    value = jerry_value_copy(resolved->handle);
  }

  js__exit(previous);

  return value;
}

int
js_instantiate_module(js_env_t *env, js_module_t *module, js_module_resolve_cb cb, void *data) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  jerry_module_state_t state = jerry_module_state(module->handle);

  if (state == JERRY_MODULE_STATE_LINKING || state == JERRY_MODULE_STATE_EVALUATING) {
    err = js_throw_error(env, NULL, "Cannot instantiate a module that is already being instantiated or evaluated");
    assert(err == 0);

    return js__error(env);
  }

  module->resolve = cb;
  module->resolve_data = data;

  env->depth++;

  jerry_value_t exception = jerry_module_link(module->handle, js__on_module_resolve, module);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(exception)) {
    if (env->depth) {
      env->exception = exception;
    } else {
      js__uncaught_exception(env, exception);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  jerry_value_free(exception);

  return 0;
}

int
js_run_module(js_env_t *env, js_module_t *module, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  jerry_module_state_t state = jerry_module_state(module->handle);

  if (state != JERRY_MODULE_STATE_LINKED && state != JERRY_MODULE_STATE_EVALUATED && state != JERRY_MODULE_STATE_ERROR) {
    err = js_throw_error(env, NULL, state == JERRY_MODULE_STATE_EVALUATING ? "Cannot run a module that is already evaluating" : "Cannot run an uninstantiated module");
    assert(err == 0);

    return js__error(env);
  }

  env->depth++;

  jerry_value_t value;

  bool aborted = false;

  if (state == JERRY_MODULE_STATE_EVALUATED) {
    // The engine hands back the result of an evaluation once only, so a module
    // that has already run is not run again.
    value = jerry_undefined();
  } else {
    value = jerry_module_evaluate(module->handle);

    // An exception from the evaluate callback of a synthetic module aborts the
    // evaluation, which then fails rather than handing back a promise for
    // something that never ran. A module that already errored keeps the
    // rejection it earned then.
    aborted = state == JERRY_MODULE_STATE_LINKED && module->evaluate && jerry_value_is_exception(value);
  }

  jerry_value_t promise = 0;

  if (!aborted) {
    promise = jerry_promise();

    if (jerry_value_is_exception(value)) {
      value = jerry_exception_value(value, true);

      jerry_value_free(jerry_promise_reject(promise, value));
    } else if (env->exception) {
      jerry_value_free(value);

      value = jerry_exception_value(env->exception, true);

      env->exception = 0;

      jerry_value_free(jerry_promise_reject(promise, value));
    } else {
      jerry_value_free(jerry_promise_resolve(promise, value));
    }

    jerry_value_free(value);
  }

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (aborted) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(promise);
  else {
    *result = js__value_to_abi(promise);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

static void
js__on_reference_finalize(void *data, jerry_object_native_info_t *info) {
  js_ref_t *reference = data;

  if (reference->symbol) jerry_value_free(reference->symbol);

  reference->value = 0;
  reference->count = 0;
  reference->symbol = 0;
  reference->finalized = true;
}

static const jerry_object_native_info_t js__reference = {
  .free_cb = js__on_reference_finalize,
};

static inline void
js__set_weak_reference(js_env_t *env, js_ref_t *reference) {
  if (reference->finalized) return;

  if (jerry_value_is_object(reference->value)) {
    jerry_value_t description = jerry_string_sz("reference");

    reference->symbol = jerry_symbol_with_description(description);

    jerry_value_free(description);

    jerry_value_t external = jerry_object();

    jerry_object_set_native_ptr(external, &js__reference, reference);

    jerry_object_set_internal(reference->value, reference->symbol, external);

    jerry_value_free(external);

    jerry_value_free(reference->value);
  }
}

static inline void
js__clear_weak_reference(js_env_t *env, js_ref_t *reference) {
  if (reference->finalized) return;

  if (jerry_value_is_object(reference->value)) {
    reference->value = jerry_value_copy(reference->value);

    jerry_value_t external = jerry_object_get_internal(reference->value, reference->symbol);

    jerry_object_delete_native_ptr(external, &js__reference);

    jerry_object_delete_internal(reference->value, reference->symbol);

    jerry_value_free(external);

    jerry_value_free(reference->symbol);

    reference->symbol = 0;
  }
}

int
js_create_reference(js_env_t *env, js_value_t *value, uint32_t count, js_ref_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  js_ref_t *reference = malloc(sizeof(js_ref_t));

  reference->value = jerry_value_copy(js__value_from_abi(value));
  reference->count = count;
  reference->symbol = 0;
  reference->finalized = false;

  if (reference->count == 0) js__set_weak_reference(env, reference);

  *result = reference;

  return 0;
}

int
js_delete_reference(js_env_t *env, js_ref_t *reference) {
  // Allow continuing even with a pending exception

  js__enter(env);

  if (reference->count == 0) js__clear_weak_reference(env, reference);

  jerry_value_free(reference->value);

  free(reference);

  return 0;
}

int
js_reference_ref(js_env_t *env, js_ref_t *reference, uint32_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  reference->count++;

  if (reference->count == 1) js__clear_weak_reference(env, reference);

  if (result) *result = reference->count;

  return 0;
}

int
js_reference_unref(js_env_t *env, js_ref_t *reference, uint32_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  if (reference->count > 0) {
    reference->count--;

    if (reference->count == 0) js__set_weak_reference(env, reference);
  }

  if (result) *result = reference->count;

  return 0;
}

int
js_get_reference_value(js_env_t *env, js_ref_t *reference, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  if (reference->finalized) *result = NULL;
  else {
    *result = js__value_to_abi(jerry_value_copy(reference->value));

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

int
js_define_class(js_env_t *env, const char *name, size_t len, js_function_cb constructor, void *data, js_property_descriptor_t const properties[], size_t properties_len, js_value_t **result) {
  if (env->exception) return js__error(env);

  int err;

  js_value_t *class;
  err = js_create_function(env, name, len, constructor, data, &class);
  assert(err == 0);

  js_value_t *prototype;
  err = js_create_object(env, &prototype);
  assert(err == 0);

  err = js_set_named_property(env, class, "prototype", prototype);
  assert(err == 0);

  size_t instance_properties_len = 0;
  size_t static_properties_len = 0;

  for (size_t i = 0; i < properties_len; i++) {
    const js_property_descriptor_t *property = &properties[i];

    if ((property->attributes & js_static) == 0) {
      instance_properties_len++;
    } else {
      static_properties_len++;
    }
  }

  if (instance_properties_len) {
    js_property_descriptor_t *instance_properties = malloc(sizeof(js_property_descriptor_t) * instance_properties_len);

    for (size_t i = 0, j = 0; i < properties_len; i++) {
      const js_property_descriptor_t *property = &properties[i];

      if ((property->attributes & js_static) == 0) {
        instance_properties[j++] = *property;
      }
    }

    err = js_define_properties(env, prototype, instance_properties, instance_properties_len);
    assert(err == 0);

    free(instance_properties);
  }

  if (static_properties_len) {
    js_property_descriptor_t *static_properties = malloc(sizeof(js_property_descriptor_t) * static_properties_len);

    for (size_t i = 0, j = 0; i < properties_len; i++) {
      const js_property_descriptor_t *property = &properties[i];

      if ((property->attributes & js_static) != 0) {
        static_properties[j++] = *property;
      }
    }

    err = js_define_properties(env, class, static_properties, static_properties_len);
    assert(err == 0);

    free(static_properties);
  }

  *result = class;

  return 0;
}

int
js_define_properties(js_env_t *env, js_value_t *object, js_property_descriptor_t const properties[], size_t properties_len) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  for (size_t i = 0; i < properties_len; i++) {
    const js_property_descriptor_t *property = &properties[i];

    uint16_t flags = JERRY_PROP_IS_WRITABLE_DEFINED | JERRY_PROP_IS_ENUMERABLE_DEFINED | JERRY_PROP_IS_CONFIGURABLE_DEFINED;

    if ((property->attributes & js_writable) != 0 || property->getter || property->setter) {
      flags |= JERRY_PROP_IS_WRITABLE;
    }

    if ((property->attributes & js_enumerable) != 0) {
      flags |= JERRY_PROP_IS_ENUMERABLE;
    }

    if ((property->attributes & js_configurable) != 0) {
      flags |= JERRY_PROP_IS_CONFIGURABLE;
    }

    jerry_value_t value, getter, setter;

    if (property->getter || property->setter) {
      if (property->getter) {
        flags |= JERRY_PROP_IS_GET_DEFINED;

        js_value_t *fn;
        err = js_create_function(env, "fn", -1, property->getter, property->data, &fn);
        assert(err == 0);

        getter = js__value_from_abi(fn);
      }

      if (property->setter) {
        flags |= JERRY_PROP_IS_SET_DEFINED;

        js_value_t *fn;
        err = js_create_function(env, "fn", -1, property->setter, property->data, &fn);
        assert(err == 0);

        setter = js__value_from_abi(fn);
      }
    } else if (property->method) {
      flags |= JERRY_PROP_IS_VALUE_DEFINED;

      js_value_t *fn;
      err = js_create_function(env, "fn", -1, property->method, property->data, &fn);
      assert(err == 0);

      value = js__value_from_abi(fn);
    } else {
      flags |= JERRY_PROP_IS_VALUE_DEFINED;

      value = js__value_from_abi(property->value);
    }

    jerry_property_descriptor_t descriptor = {
      flags,
      value,
      getter,
      setter,
    };

    jerry_value_t exception = jerry_object_define_own_prop(js__value_from_abi(object), js__value_from_abi(property->name), &descriptor);

    if (jerry_value_is_exception(exception)) {
      if (env->depth) {
        env->exception = exception;
      } else {
        js__uncaught_exception(env, exception);

        js__stack_emptied(env);
      }

      return js__error(env);
    }

    jerry_value_free(exception);
  }

  return 0;
}

static void
js__on_wrap_finalize(void *data, jerry_object_native_info_t *info) {
  js_finalizer_t *finalizer = data;

  if (finalizer->cb) js__finalize(finalizer->env, finalizer->cb, finalizer->data, finalizer->hint);

  free(finalizer);
}

static const jerry_object_native_info_t js__wrap = {
  .free_cb = js__on_wrap_finalize,
};

int
js_wrap(js_env_t *env, js_value_t *object, void *data, js_finalize_cb finalize_cb, void *finalize_hint, js_ref_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  if (jerry_object_has_native_ptr(js__value_from_abi(object), &js__wrap)) {
    err = js_throw_errorf(env, NULL, "Object is already wrapped");
    assert(err == 0);

    return js__error(env);
  }

  js_finalizer_t *finalizer = malloc(sizeof(js_finalizer_t));

  finalizer->env = env;
  finalizer->data = data;
  finalizer->cb = finalize_cb;
  finalizer->hint = finalize_hint;

  jerry_object_set_native_ptr(js__value_from_abi(object), &js__wrap, finalizer);

  if (result) return js_create_reference(env, object, 0, result);

  return 0;
}

int
js_unwrap(js_env_t *env, js_value_t *object, void **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  js_finalizer_t *finalizer = jerry_object_get_native_ptr(js__value_from_abi(object), &js__wrap);

  if (finalizer == NULL) {
    err = js_throw_type_error(env, NULL, "Object is not wrapped");
    assert(err == 0);

    return js__error(env);
  }

  *result = finalizer->data;

  return 0;
}

int
js_remove_wrap(js_env_t *env, js_value_t *object, void **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  js_finalizer_t *finalizer = jerry_object_get_native_ptr(js__value_from_abi(object), &js__wrap);

  if (finalizer == NULL) {
    err = js_throw_type_error(env, NULL, "Object is not wrapped");
    assert(err == 0);

    return js__error(env);
  }

  jerry_object_delete_native_ptr(js__value_from_abi(object), &js__wrap);

  if (result) *result = finalizer->data;

  free(finalizer);

  return 0;
}

static void
js__on_delegate_finalize(void *data, jerry_object_native_info_t *info) {
  js_delegate_t *delegate = data;

  if (delegate->finalize_cb) js__finalize(delegate->env, delegate->finalize_cb, delegate->data, delegate->finalize_hint);

  free(delegate);
}

static js_value_t *
js__on_delegate_get(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 3;
  js_value_t *argv[3];

  js_delegate_t *delegate;
  err = js_get_callback_info(env, info, &argc, argv, NULL, (void **) &delegate);
  assert(err == 0);

  assert(argc == 3);

  return delegate->callbacks.get(env, argv[1], delegate->data);
}

static js_value_t *
js__on_delegate_has(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 2;
  js_value_t *argv[2];

  js_delegate_t *delegate;
  err = js_get_callback_info(env, info, &argc, argv, NULL, (void **) &delegate);
  assert(err == 0);

  assert(argc == 2);

  bool exists = delegate->callbacks.has(env, argv[1], delegate->data);

  if (env->exception) return NULL;

  js_value_t *result;
  err = js_get_boolean(env, exists, &result);
  assert(err == 0);

  return result;
}

static js_value_t *
js__on_delegate_set(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 4;
  js_value_t *argv[4];

  js_delegate_t *delegate;
  err = js_get_callback_info(env, info, &argc, argv, NULL, (void **) &delegate);
  assert(err == 0);

  assert(argc == 4);

  bool success = delegate->callbacks.set(env, argv[1], argv[2], delegate->data);

  if (env->exception) return NULL;

  js_value_t *result;
  err = js_get_boolean(env, success, &result);
  assert(err == 0);

  return result;
}

static js_value_t *
js__on_delegate_delete_property(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 2;
  js_value_t *argv[2];

  js_delegate_t *delegate;
  err = js_get_callback_info(env, info, &argc, argv, NULL, (void **) &delegate);
  assert(err == 0);

  assert(argc == 2);

  bool success = delegate->callbacks.delete_property(env, argv[1], delegate->data);

  if (env->exception) return NULL;

  js_value_t *result;
  err = js_get_boolean(env, success, &result);
  assert(err == 0);

  return result;
}

static js_value_t *
js__on_delegate_own_keys(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 1;
  js_value_t *argv[1];

  js_delegate_t *delegate;
  err = js_get_callback_info(env, info, &argc, argv, NULL, (void **) &delegate);
  assert(err == 0);

  assert(argc == 1);

  return delegate->callbacks.own_keys(env, delegate->data);
}

static const jerry_object_native_info_t js__delegate = {
  .free_cb = js__on_delegate_finalize,
};

int
js_create_delegate(js_env_t *env, const js_delegate_callbacks_t *callbacks, void *data, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  int err;

  js_delegate_t *delegate = malloc(sizeof(js_delegate_t));

  delegate->env = env;
  delegate->data = data;
  delegate->finalize_cb = finalize_cb;
  delegate->finalize_hint = finalize_hint;

  memcpy(&delegate->callbacks, callbacks, sizeof(js_delegate_callbacks_t));

  jerry_value_t target = jerry_object();
  jerry_value_t handler = jerry_object();

  if (callbacks->get) {
    js_value_t *fn;
    err = js_create_function(env, "get", -1, js__on_delegate_get, delegate, &fn);
    assert(err == 0);

    err = js_set_named_property(env, js__value_to_abi(handler), "get", fn);
    assert(err == 0);
  }

  if (callbacks->has) {
    js_value_t *fn;
    err = js_create_function(env, "has", -1, js__on_delegate_has, delegate, &fn);
    assert(err == 0);

    err = js_set_named_property(env, js__value_to_abi(handler), "has", fn);
    assert(err == 0);
  }

  if (callbacks->set) {
    js_value_t *fn;
    err = js_create_function(env, "set", -1, js__on_delegate_set, delegate, &fn);
    assert(err == 0);

    err = js_set_named_property(env, js__value_to_abi(handler), "set", fn);
    assert(err == 0);
  }

  if (callbacks->delete_property) {
    js_value_t *fn;
    err = js_create_function(env, "deleteProperty", -1, js__on_delegate_delete_property, delegate, &fn);
    assert(err == 0);

    err = js_set_named_property(env, js__value_to_abi(handler), "deleteProperty", fn);
    assert(err == 0);
  }

  if (callbacks->own_keys) {
    js_value_t *fn;
    err = js_create_function(env, "ownKeys", -1, js__on_delegate_own_keys, delegate, &fn);
    assert(err == 0);

    err = js_set_named_property(env, js__value_to_abi(handler), "ownKeys", fn);
    assert(err == 0);
  }

  jerry_value_t proxy = jerry_proxy(target, handler);

  jerry_object_set_native_ptr(proxy, &js__delegate, delegate);

  jerry_value_free(target);
  jerry_value_free(handler);

  *result = js__value_to_abi(proxy);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

static void
js__on_finalizer_finalize(void *data, jerry_object_native_info_t *info) {
  js_finalizer_list_t *next = data, *prev;

  while (next) {
    js_finalizer_t *finalizer = &next->finalizer;

    if (finalizer->cb) js__finalize(finalizer->env, finalizer->cb, finalizer->data, finalizer->hint);

    prev = next;
    next = next->next;

    free(prev);
  }
}

static const jerry_object_native_info_t js__finalizer = {
  .free_cb = js__on_finalizer_finalize,
};

int
js_add_finalizer(js_env_t *env, js_value_t *object, void *data, js_finalize_cb finalize_cb, void *finalize_hint, js_ref_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  js_finalizer_list_t *next = malloc(sizeof(js_finalizer_list_t));

  js_finalizer_t *finalizer = &next->finalizer;

  finalizer->env = env;
  finalizer->data = data;
  finalizer->cb = finalize_cb;
  finalizer->hint = finalize_hint;

  next->next = jerry_object_get_native_ptr(js__value_from_abi(object), &js__finalizer);

  jerry_object_set_native_ptr(js__value_from_abi(object), &js__finalizer, next);

  if (result) return js_create_reference(env, object, 0, result);

  return 0;
}

static void
js__on_type_tag_finalize(void *data, jerry_object_native_info_t *info) {
  free(data);
}

static const jerry_object_native_info_t js__type_tag = {
  .free_cb = js__on_type_tag_finalize,
};

int
js_add_type_tag(js_env_t *env, js_value_t *object, const js_type_tag_t *tag) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  if (jerry_object_has_native_ptr(js__value_from_abi(object), &js__type_tag)) {
    err = js_throw_errorf(env, NULL, "Object is already type tagged");
    assert(err == 0);

    return js__error(env);
  }

  js_type_tag_t *existing = malloc(sizeof(js_type_tag_t));

  existing->lower = tag->lower;
  existing->upper = tag->upper;

  jerry_object_set_native_ptr(js__value_from_abi(object), &js__type_tag, existing);

  return 0;
}

int
js_check_type_tag(js_env_t *env, js_value_t *object, const js_type_tag_t *tag, bool *result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  js_type_tag_t *existing = jerry_object_get_native_ptr(js__value_from_abi(object), &js__type_tag);

  *result = existing != NULL && existing->lower == tag->lower && existing->upper == tag->upper;

  return 0;
}

int
js_create_int32(js_env_t *env, int32_t value, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_number((double) value));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_uint32(js_env_t *env, uint32_t value, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_number((double) value));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_int64(js_env_t *env, int64_t value, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_number((double) value));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_double(js_env_t *env, double value, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_number(value));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_bigint_int64(js_env_t *env, int64_t value, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_bigint((uint64_t *) &value, 1, value < 0));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_bigint_uint64(js_env_t *env, uint64_t value, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_bigint(&value, 1, false));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_bigint_words(js_env_t *env, int sign, const uint64_t *words, size_t len, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_bigint(words, (uint32_t) len, sign));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

// The engine cannot represent a string longer than `js_platform_limits_t` gives
// for `string_length`, so an out-of-range length is refused before any of the
// text behind it is read.
static inline int
js__check_string_length(js_env_t *env, size_t len) {
  int err;

  if (len == (size_t) -1 || len <= INT32_MAX) return 0;

  err = js_throw_range_error(env, NULL, "Invalid string length");
  assert(err == 0);

  return js__error(env);
}

int
js_create_string_utf8(js_env_t *env, const utf8_t *str, size_t len, js_value_t **result) {
  js__enter(env);

  int err;

  err = js__check_string_length(env, len);
  if (err < 0) return err;

  if (len == (size_t) -1) len = strlen((const char *) str);

  if (len > UINT32_MAX) {
    err = js_throw_range_error(env, NULL, "String allocation failed");
    assert(err == 0);

    return js__error(env);
  }

  jerry_value_t value = jerry_string(str, len, JERRY_ENCODING_UTF8);

  *result = js__value_to_abi(value);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_string_utf16le(js_env_t *env, const utf16_t *str, size_t len, js_value_t **result) {
  js__enter(env);

  int err;

  err = js__check_string_length(env, len);
  if (err < 0) return err;

  if (len == (size_t) -1) len = wcslen((wchar_t *) str);

  size_t utf8_len = utf8_length_from_utf16le(str, len);

  if (utf8_len > UINT32_MAX) {
    err = js_throw_range_error(env, NULL, "String allocation failed");
    assert(err == 0);

    return js__error(env);
  }

  utf8_t *utf8 = malloc(utf8_len);

  utf16le_convert_to_utf8(str, len, utf8);

  jerry_value_t value = jerry_string(utf8, utf8_len, JERRY_ENCODING_UTF8);

  free(utf8);

  *result = js__value_to_abi(value);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_string_latin1(js_env_t *env, const latin1_t *str, size_t len, js_value_t **result) {
  js__enter(env);

  int err;

  err = js__check_string_length(env, len);
  if (err < 0) return err;

  if (len == (size_t) -1) len = strlen((char *) str);

  size_t utf8_len = utf8_length_from_latin1(str, len);

  if (utf8_len > UINT32_MAX) {
    err = js_throw_range_error(env, NULL, "String allocation failed");
    assert(err == 0);

    return js__error(env);
  }

  utf8_t *utf8 = malloc(utf8_len);

  latin1_convert_to_utf8(str, len, utf8);

  jerry_value_t value = jerry_string(utf8, utf8_len, JERRY_ENCODING_UTF8);

  free(utf8);

  *result = js__value_to_abi(value);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_external_string_utf8(js_env_t *env, utf8_t *str, size_t len, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result, bool *copied) {
  int err;
  err = js_create_string_utf8(env, str, len, result);
  if (err < 0) return err;

  if (copied) *copied = true;

  if (finalize_cb) finalize_cb(env, str, finalize_hint);

  return 0;
}

int
js_create_external_string_utf16le(js_env_t *env, utf16_t *str, size_t len, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result, bool *copied) {
  int err;
  err = js_create_string_utf16le(env, str, len, result);
  if (err < 0) return err;

  if (copied) *copied = true;

  if (finalize_cb) finalize_cb(env, str, finalize_hint);

  return 0;
}

int
js_create_external_string_latin1(js_env_t *env, latin1_t *str, size_t len, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result, bool *copied) {
  int err;
  err = js_create_string_latin1(env, str, len, result);
  if (err < 0) return err;

  if (copied) *copied = true;

  if (finalize_cb) finalize_cb(env, str, finalize_hint);

  return 0;
}

int
js_create_property_key_utf8(js_env_t *env, const utf8_t *str, size_t len, js_value_t **result) {
  return js_create_string_utf8(env, str, len, result);
}

int
js_create_property_key_utf16le(js_env_t *env, const utf16_t *str, size_t len, js_value_t **result) {
  return js_create_string_utf16le(env, str, len, result);
}

int
js_create_property_key_latin1(js_env_t *env, const latin1_t *str, size_t len, js_value_t **result) {
  return js_create_string_latin1(env, str, len, result);
}

int
js_create_symbol(js_env_t *env, js_value_t *description, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t symbol = jerry_symbol_with_description(js__value_from_abi(description));

  *result = js__value_to_abi(symbol);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_symbol_for(js_env_t *env, const char *description, size_t len, js_value_t **result) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

int
js_create_object(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_object());

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_object_with_prototype(js_env_t *env, js_value_t *prototype, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t object = jerry_object();

  jerry_value_free(jerry_object_set_proto(object, js__value_from_abi(prototype)));

  *result = js__value_to_abi(object);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_object_with_properties(js_env_t *env, js_value_t *prototype, js_value_t *const property_names[], js_value_t *const property_values[], size_t property_count, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t object = jerry_object();

  jerry_value_free(jerry_object_set_proto(object, js__value_from_abi(prototype)));

  for (size_t i = 0; i < property_count; i++) {
    jerry_value_free(jerry_object_set(object, js__value_from_abi(property_names[i]), js__value_from_abi(property_values[i])));
  }

  *result = js__value_to_abi(object);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

static void
js__on_function_finalize(void *data, jerry_object_native_info_t *info) {
  free(data);
}

static const jerry_object_native_info_t js__function = {
  .free_cb = js__on_function_finalize,
};

static jerry_value_t
js__on_function_call(const jerry_call_info_t *info, const jerry_value_t argv[], const jerry_length_t argc) {
  int err;

  js_callback_t *callback = jerry_object_get_native_ptr(info->function, &js__function);

  js_callback_info_t callback_info = {
    .callback = callback,
    .info = info,
    .argv = argv,
    .argc = argc,
  };

  js_env_t *env = callback->env;

  js_env_scope_t previous = js__enter(env);

  js_handle_scope_t *scope;
  err = js_open_handle_scope(env, &scope);
  assert(err == 0);

  js_value_t *result = callback->cb(env, &callback_info);

  jerry_value_t value;

  if (env->exception) {
    value = env->exception;

    env->exception = 0;
  } else {
    value = jerry_value_copy(js__value_from_abi(result));
  }

  err = js_close_handle_scope(env, scope);
  assert(err == 0);

  js__exit(previous);

  return value;
}

int
js_create_function(js_env_t *env, const char *name, size_t len, js_function_cb cb, void *data, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  js_callback_t *callback = malloc(sizeof(js_callback_t));

  callback->env = env;
  callback->cb = cb;
  callback->data = data;

  jerry_value_t function = jerry_function_external(js__on_function_call);

  jerry_object_set_native_ptr(function, &js__function, callback);

  *result = js__value_to_abi(function);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_compile_function(js_env_t *env, const char *name, size_t name_len, const char *file, size_t file_len, js_value_t *const args[], size_t args_len, int offset, js_value_t *source, js_value_t **result) {
  return js_compile_function_with_code_cache(env, name, name_len, file, file_len, args, args_len, offset, source, NULL, 0, NULL, result);
}

int
js_compile_function_with_code_cache(js_env_t *env, const char *name, size_t name_len, const char *file, size_t file_len, js_value_t *const args[], size_t args_len, int offset, js_value_t *source, const void *cached_data, size_t cached_data_len, bool *cache_rejected, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  if (cache_rejected) *cache_rejected = false;

  if (file_len == (size_t) -1) file_len = strlen(file);

  if (file_len > UINT32_MAX) {
    err = js_throw_range_error(env, NULL, "String allocation failed");
    assert(err == 0);

    return js__error(env);
  }

  jerry_value_t source_name = jerry_string((const jerry_char_t *) file, file_len, JERRY_ENCODING_UTF8);

  // Mint a unique identifier for the function and carry it as the user value so
  // it can be recovered as the referrer of any dynamic import(). The identifier
  // is embedder state, not part of any snapshot, so it is minted afresh on every
  // load whether or not the compile is served from a cache.
  jerry_value_t id = jerry_symbol_with_description(source_name);

  jerry_value_t user_value = js__module_user_value(source_name, id);

  jerry_value_t handle;

  bool loaded = false;

  if (cached_data != NULL) {
    // Load the compiled bytecode from the snapshot as a function, re-supplying
    // a fresh [name, id] user value so the identifier re-establishes exactly as
    // on the non-cached path. The argument list is baked into the snapshot.
    jerry_exec_snapshot_option_values_t snapshot_options = {
      .source_name = source_name,
      .user_value = user_value,
    };

    handle = jerry_exec_snapshot(
      (const uint32_t *) cached_data,
      cached_data_len,
      0,
      JERRY_SNAPSHOT_EXEC_COPY_DATA | JERRY_SNAPSHOT_EXEC_LOAD_AS_FUNCTION | JERRY_SNAPSHOT_EXEC_HAS_SOURCE_NAME | JERRY_SNAPSHOT_EXEC_HAS_USER_VALUE,
      &snapshot_options
    );

    if (jerry_value_is_exception(handle)) {
      jerry_value_free(handle);

      if (cache_rejected) *cache_rejected = true;

      cached_data = NULL;
    } else {
      loaded = true;
    }
  }

  if (!loaded) {
    size_t buf_len = 0;

    for (int i = 0; i < args_len; i++) {
      if (i != 0) buf_len += 2;

      buf_len += jerry_string_size(js__value_from_abi(args[i]), JERRY_ENCODING_UTF8);
    }

    char *buf = malloc(buf_len + 1 /* NULL */);

    size_t j = 0;

    for (int i = 0; i < args_len; i++) {
      if (i != 0) {
        buf[j++] = ',';
        buf[j++] = ' ';
      }

      j += jerry_string_to_buffer(js__value_from_abi(args[i]), JERRY_ENCODING_UTF8, (uint8_t *) &buf[j], buf_len - j);
    }

    buf[j] = '\0';

    jerry_value_t argument_list = jerry_string_sz(buf);

    jerry_parse_options_t options = {
      .options = JERRY_PARSE_HAS_SOURCE_NAME | JERRY_PARSE_HAS_START | JERRY_PARSE_HAS_USER_VALUE | JERRY_PARSE_HAS_ARGUMENT_LIST,
      .source_name = source_name,
      .start_line = 1,
      .start_column = offset,
      .user_value = user_value,
      .argument_list = argument_list,
    };

    free(buf);

    handle = jerry_parse_value(js__value_from_abi(source), &options);

    jerry_value_free(argument_list);
  }

  jerry_value_free(id);
  jerry_value_free(user_value);
  jerry_value_free(source_name);

  if (jerry_value_is_exception(handle)) {
    if (env->depth) {
      env->exception = handle;
    } else {
      js__uncaught_exception(env, handle);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  jerry_value_t length = jerry_object_get_sz(handle, "length");

  // An argument name that is not an identifier can still parse as part of the
  // argument list, an empty name and one smuggling several arguments among
  // them, and the engine takes those without a word. Either way the function
  // ends up with a different arity than it was asked for.
  bool arity = jerry_value_as_number(length) == (double) args_len;

  jerry_value_free(length);

  if (!arity) {
    jerry_value_free(handle);

    err = js_throw_errorf(env, NULL, "Could not compile function");
    assert(err == 0);

    return js__error(env);
  }

  *result = js__value_to_abi(handle);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_function_code_cache(js_env_t *env, js_value_t *function, const void **data, size_t *len, js_code_cache_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  // Size the snapshot buffer generously, then grow and retry on overflow.
  // jerry_generate_snapshot() writes into a caller-provided buffer and reports
  // "buffer too small" as a RANGE exception; there is no way to query the
  // required size up front. A compiled function is typically small, so start at
  // a fixed capacity rather than sizing against a source (which is not retained
  // for functions).
  size_t capacity = 4096;

  // Cap the growth so a function that genuinely cannot be snapshotted surfaces
  // its error instead of looping.
  const size_t max_capacity = 256 * 1024 * 1024;

  uint32_t *buffer = malloc(capacity);

  jerry_value_t rc = jerry_generate_snapshot(js__value_from_abi(function), 0, buffer, capacity);

  while (jerry_value_is_exception(rc) && capacity < max_capacity) {
    jerry_value_free(rc);

    capacity *= 2;

    buffer = realloc(buffer, capacity);

    rc = jerry_generate_snapshot(js__value_from_abi(function), 0, buffer, capacity);
  }

  if (jerry_value_is_exception(rc)) {
    free(buffer);

    if (env->depth) {
      env->exception = rc;
    } else {
      js__uncaught_exception(env, rc);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  size_t size = (size_t) jerry_value_as_number(rc);

  jerry_value_free(rc);

  return js__create_code_cache(realloc(buffer, size), size, data, len, result);
}

int
js_create_function_with_source(js_env_t *env, const char *name, size_t name_len, const char *file, size_t file_len, js_value_t *const args[], size_t args_len, int offset, js_value_t *source, js_value_t **result) {
  return js_compile_function(env, name, name_len, file, file_len, args, args_len, offset, source, result);
}

int
js_create_typed_function(js_env_t *env, const char *name, size_t len, js_function_cb cb, const js_callback_signature_t *signature, const void *address, void *data, js_value_t **result) {
  return js_create_function(env, name, len, cb, data, result);
}

int
js_get_function_id(js_env_t *env, js_value_t *function, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  // Recover the identifier carried by the user value of the function. Functions
  // compiled with `js_create_function_with_source()` carry a two-element array
  // of `[name, id]`, but fall back to the environment's default identifier
  // should the user value originate elsewhere.

  jerry_value_t user_value = jerry_source_user_value(js__value_from_abi(function));

  jerry_value_t id;

  if (jerry_value_is_array(user_value) && jerry_array_length(user_value) == 2) {
    id = jerry_object_get_index(user_value, 1);
  } else {
    id = jerry_value_copy(js__default_module_id(env));
  }

  jerry_value_free(user_value);

  *result = js__value_to_abi(id);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_array(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_array(0));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_array_with_length(js_env_t *env, size_t len, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_array(len));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_array_with_elements(js_env_t *env, js_value_t *const elements[], size_t element_count, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t array = jerry_array(element_count);

  for (size_t i = 0; i < element_count; i++) {
    jerry_value_free(jerry_object_set_index(array, i, js__value_from_abi(elements[i])));
  }

  *result = js__value_to_abi(array);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

static void
js__on_external_finalize(void *data, jerry_object_native_info_t *info) {
  js_finalizer_t *finalizer = data;

  if (finalizer->cb) js__finalize(finalizer->env, finalizer->cb, finalizer->data, finalizer->hint);

  free(finalizer);
}

static const jerry_object_native_info_t js__external = {
  .free_cb = js__on_external_finalize,
};

typedef struct {
  jerry_value_t *objects;
  size_t len;
  size_t capacity;
} js_finalizable_objects_t;

static bool
js__collect_finalizable_object(const jerry_value_t object, void *data, void *opaque) {
  js_finalizable_objects_t *objects = opaque;

  if (objects->len == objects->capacity) {
    objects->capacity = objects->capacity ? objects->capacity * 2 : 16;
    objects->objects = realloc(objects->objects, objects->capacity * sizeof(jerry_value_t));
  }

  objects->objects[objects->len++] = jerry_value_copy(object);

  return true;
}

// Invokes the finalize callbacks of the objects that are still alive as the
// environment is destroyed, while the engine can still service them. Clearing
// each native pointer first keeps `jerry_cleanup()` from invoking them again.
static void
js__finalize_objects(js_env_t *env) {
  static const jerry_object_native_info_t *infos[] = {
    &js__wrap,
    &js__delegate,
    &js__finalizer,
    &js__external,
  };

  for (size_t i = 0; i < sizeof(infos) / sizeof(infos[0]); i++) {
    const jerry_object_native_info_t *info = infos[i];

    js_finalizable_objects_t objects = {NULL, 0, 0};

    jerry_foreach_live_object_with_info(info, js__collect_finalizable_object, &objects);

    for (size_t j = 0; j < objects.len; j++) {
      jerry_value_t object = objects.objects[j];

      void *data = jerry_object_get_native_ptr(object, info);

      if (data) {
        jerry_object_delete_native_ptr(object, info);

        info->free_cb(data, (jerry_object_native_info_t *) info);
      }

      jerry_value_free(object);
    }

    free(objects.objects);
  }
}

int
js_create_external(js_env_t *env, void *data, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  js_finalizer_t *finalizer = malloc(sizeof(js_finalizer_t));

  finalizer->env = env;
  finalizer->data = data;
  finalizer->cb = finalize_cb;
  finalizer->hint = finalize_hint;

  jerry_value_t external = jerry_object();

  jerry_object_set_native_ptr(external, &js__external, finalizer);

  *result = js__value_to_abi(external);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_date(js_env_t *env, double time, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t global = jerry_current_realm();
  jerry_value_t constructor = jerry_object_get_sz(global, "Date");
  jerry_value_t arg = jerry_number(time);
  jerry_value_t date = jerry_construct(constructor, &arg, 1);

  jerry_value_free(global);
  jerry_value_free(constructor);
  jerry_value_free(arg);

  *result = js__value_to_abi(date);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

// The code of an error is its own property, so it is defined rather than set
// to keep setters on the prototype chain from running.
static inline void
js__define_error_code(jerry_value_t error, jerry_value_t code) {
  jerry_property_descriptor_t descriptor = {
    JERRY_PROP_IS_VALUE_DEFINED | JERRY_PROP_IS_WRITABLE_DEFINED | JERRY_PROP_IS_WRITABLE | JERRY_PROP_IS_ENUMERABLE_DEFINED | JERRY_PROP_IS_ENUMERABLE | JERRY_PROP_IS_CONFIGURABLE_DEFINED | JERRY_PROP_IS_CONFIGURABLE,
    code,
  };

  jerry_value_t key = jerry_string_sz("code");

  jerry_value_t result = jerry_object_define_own_prop(error, key, &descriptor);

  assert(!jerry_value_is_exception(result));

  jerry_value_free(result);
  jerry_value_free(key);
}

int
js_create_error(js_env_t *env, js_value_t *code, js_value_t *message, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t error = jerry_error(JERRY_ERROR_COMMON, js__value_from_abi(message));

  if (code) js__define_error_code(error, js__value_from_abi(code));

  *result = js__value_to_abi(error);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_type_error(js_env_t *env, js_value_t *code, js_value_t *message, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t error = jerry_error(JERRY_ERROR_TYPE, js__value_from_abi(message));

  if (code) js__define_error_code(error, js__value_from_abi(code));

  *result = js__value_to_abi(error);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_range_error(js_env_t *env, js_value_t *code, js_value_t *message, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t error = jerry_error(JERRY_ERROR_RANGE, js__value_from_abi(message));

  if (code) js__define_error_code(error, js__value_from_abi(code));

  *result = js__value_to_abi(error);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_syntax_error(js_env_t *env, js_value_t *code, js_value_t *message, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t error = jerry_error(JERRY_ERROR_SYNTAX, js__value_from_abi(message));

  if (code) js__define_error_code(error, js__value_from_abi(code));

  *result = js__value_to_abi(error);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_reference_error(js_env_t *env, js_value_t *code, js_value_t *message, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t error = jerry_error(JERRY_ERROR_REFERENCE, js__value_from_abi(message));

  if (code) js__define_error_code(error, js__value_from_abi(code));

  *result = js__value_to_abi(error);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_get_error_location(js_env_t *env, js_value_t *error, js_error_location_t *result) {
  js__enter(env);

  result->name = js__value_to_abi(jerry_undefined());
  result->source = js__value_to_abi(jerry_undefined());
  result->line = 0;
  result->column_start = -1;
  result->column_end = -1;

  return 0;
}

int
js_create_promise(js_env_t *env, js_deferred_t **deferred, js_value_t **promise) {
  if (env->exception) return js__error(env);

  js__enter(env);

  js_deferred_t *result = malloc(sizeof(js_deferred_t));

  result->promise = jerry_promise();

  // A deferred that is never settled still holds the promise it would have
  // settled, which the environment gives back on teardown.
  intrusive_list_prepend(&env->deferreds, &result->list);

  *deferred = result;

  *promise = js__value_to_abi(result->promise);

  return 0;
}

int
js_resolve_deferred(js_env_t *env, js_deferred_t *deferred, js_value_t *resolution) {
  if (env->exception) return js__error(env);

  js__enter(env);

  // Resolving with a thenable reads its `then` property, which may run
  // JavaScript.
  env->depth++;

  jerry_value_free(jerry_promise_resolve(deferred->promise, js__value_from_abi(resolution)));

  env->depth--;

  intrusive_list_remove(&env->deferreds, &deferred->list);

  jerry_value_free(deferred->promise);

  if (env->depth == 0) js__run_microtasks(env);

  free(deferred);

  return 0;
}

int
js_reject_deferred(js_env_t *env, js_deferred_t *deferred, js_value_t *resolution) {
  if (env->exception) return js__error(env);

  js__enter(env);

  // Resolving with a thenable reads its `then` property, which may run
  // JavaScript.
  env->depth++;

  jerry_value_free(jerry_promise_reject(deferred->promise, js__value_from_abi(resolution)));

  env->depth--;

  intrusive_list_remove(&env->deferreds, &deferred->list);

  jerry_value_free(deferred->promise);

  if (env->depth == 0) js__run_microtasks(env);

  free(deferred);

  return 0;
}

int
js_get_promise_state(js_env_t *env, js_value_t *promise, js_promise_state_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_promise_state_t state = jerry_promise_state(js__value_from_abi(promise));

  switch (state) {
  case JERRY_PROMISE_STATE_PENDING:
  default:
    *result = js_promise_pending;
    break;
  case JERRY_PROMISE_STATE_FULFILLED:
    *result = js_promise_fulfilled;
    break;
  case JERRY_PROMISE_STATE_REJECTED:
    *result = js_promise_rejected;
    break;
  }

  return 0;
}

int
js_get_promise_result(js_env_t *env, js_value_t *promise, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t value = jerry_promise_result(js__value_from_abi(promise));

  assert(jerry_value_is_exception(value) == false);

  *result = js__value_to_abi(value);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

static js_arraybuffer_attachment_t *
js__attach_backing_store(js_arraybuffer_backing_store_t *backing_store) {
  js_arraybuffer_attachment_t *attachment = malloc(sizeof(js_arraybuffer_attachment_t));

  attachment->type = js_arraybuffer_backing_store;
  attachment->backing_store = backing_store;

  backing_store->references++;

  return attachment;
}

static js_arraybuffer_backing_store_t *
js__get_backing_store(jerry_value_t value) {
  uint8_t *data = jerry_arraybuffer_data(value);
  jerry_length_t len = jerry_arraybuffer_size(value);

  js_arraybuffer_backing_store_t *backing_store;

  if (data == NULL || len == 0) {
    backing_store = malloc(sizeof(js_arraybuffer_backing_store_t));

    backing_store->references = 1;
    backing_store->len = 0;
    backing_store->data = NULL;
    backing_store->external = false;

    return backing_store;
  }

  js_arraybuffer_attachment_t *attachment = jerry_arraybuffer_user_data(value);

  if (attachment == NULL) {
    backing_store = malloc(sizeof(js_arraybuffer_backing_store_t));

    backing_store->references = 1;
    backing_store->len = len;
    backing_store->data = data;
    backing_store->external = false;

    js__arraybuffer_header(data)->references++;

    return backing_store;
  }

  // The finalizer of an external buffer moves to a backing store that the
  // buffer then shares, so that the memory outlives the buffer.
  if (attachment->type == js_arraybuffer_finalizer) {
    js_finalizer_t finalizer = attachment->finalizer;

    backing_store = malloc(sizeof(js_arraybuffer_backing_store_t));

    backing_store->references = 1;
    backing_store->len = len;
    backing_store->data = data;
    backing_store->external = true;
    backing_store->finalize_cb = finalizer.cb;
    backing_store->finalize_hint = finalizer.hint;

    attachment->type = js_arraybuffer_backing_store;
    attachment->backing_store = backing_store;
  } else {
    backing_store = attachment->backing_store;
  }

  backing_store->references++;

  return backing_store;
}

int
js_create_arraybuffer(js_env_t *env, size_t len, void **data, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  if (len > UINT32_MAX) {
    err = js_throw_range_error(env, NULL, "Array buffer allocation failed");
    assert(err == 0);

    return js__error(env);
  }

  jerry_value_t value = jerry_arraybuffer(len);

  if (data) *data = jerry_arraybuffer_data(value);

  *result = js__value_to_abi(value);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_arraybuffer_with_backing_store(js_env_t *env, js_arraybuffer_backing_store_t *backing_store, void **data, size_t *len, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  if (data) *data = backing_store->data;

  if (len) *len = backing_store->len;

  jerry_value_t value;

  if (backing_store->data) {
    value = jerry_arraybuffer_external(backing_store->data, backing_store->len, js__attach_backing_store(backing_store));
  } else {
    value = jerry_arraybuffer(0);
  }

  *result = js__value_to_abi(value);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_unsafe_arraybuffer(js_env_t *env, size_t len, void **data, js_value_t **result) {
  return js_create_arraybuffer(env, len, data, result);
}

int
js_create_external_arraybuffer(js_env_t *env, void *data, size_t len, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  js_arraybuffer_attachment_t *attachment = NULL;

  // JerryScript drops the user pointer of an empty ArrayBuffer, so finalize
  // immediately as there is nothing for the ArrayBuffer to keep alive.
  if (len == 0) {
    if (finalize_cb) finalize_cb(env, data, finalize_hint);
  } else {
    attachment = malloc(sizeof(js_arraybuffer_attachment_t));

    attachment->type = js_arraybuffer_finalizer;

    js_finalizer_t *finalizer = &attachment->finalizer;

    finalizer->env = env;
    finalizer->data = data;
    finalizer->cb = finalize_cb;
    finalizer->hint = finalize_hint;
  }

  *result = js__value_to_abi(jerry_arraybuffer_external(data, len, attachment));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_detach_arraybuffer(js_env_t *env, js_value_t *arraybuffer) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_free(jerry_arraybuffer_detach(js__value_from_abi(arraybuffer)));

  return 0;
}

int
js_get_arraybuffer_backing_store(js_env_t *env, js_value_t *arraybuffer, js_arraybuffer_backing_store_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__get_backing_store(js__value_from_abi(arraybuffer));

  return 0;
}

int
js_create_sharedarraybuffer(js_env_t *env, size_t len, void **data, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  if (len > UINT32_MAX) {
    err = js_throw_range_error(env, NULL, "Array buffer allocation failed");
    assert(err == 0);

    return js__error(env);
  }

  jerry_value_t value = jerry_shared_arraybuffer(len);

  if (data) *data = jerry_arraybuffer_data(value);

  *result = js__value_to_abi(value);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_sharedarraybuffer_with_backing_store(js_env_t *env, js_arraybuffer_backing_store_t *backing_store, void **data, size_t *len, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  if (data) *data = backing_store->data;

  if (len) *len = backing_store->len;

  jerry_value_t value;

  if (backing_store->data) {
    value = jerry_shared_arraybuffer_external(backing_store->data, backing_store->len, js__attach_backing_store(backing_store));
  } else {
    value = jerry_shared_arraybuffer(0);
  }

  *result = js__value_to_abi(value);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_unsafe_sharedarraybuffer(js_env_t *env, size_t len, void **data, js_value_t **result) {
  return js_create_sharedarraybuffer(env, len, data, result);
}

int
js_create_external_sharedarraybuffer(js_env_t *env, void *data, size_t len, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  js_arraybuffer_attachment_t *attachment = NULL;

  // JerryScript drops the user pointer of an empty SharedArrayBuffer, so finalize
  // immediately as there is nothing for the SharedArrayBuffer to keep alive.
  if (len == 0) {
    if (finalize_cb) finalize_cb(env, data, finalize_hint);
  } else {
    attachment = malloc(sizeof(js_arraybuffer_attachment_t));

    attachment->type = js_arraybuffer_finalizer;

    js_finalizer_t *finalizer = &attachment->finalizer;

    finalizer->env = env;
    finalizer->data = data;
    finalizer->cb = finalize_cb;
    finalizer->hint = finalize_hint;
  }

  *result = js__value_to_abi(jerry_shared_arraybuffer_external(data, len, attachment));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_get_sharedarraybuffer_backing_store(js_env_t *env, js_value_t *sharedarraybuffer, js_arraybuffer_backing_store_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__get_backing_store(js__value_from_abi(sharedarraybuffer));

  return 0;
}

int
js_release_arraybuffer_backing_store(js_env_t *env, js_arraybuffer_backing_store_t *backing_store) {
  // Allow continuing even with a pending exception

  js__enter(env);

  js__release_backing_store(env, backing_store);

  return 0;
}

int
js_create_typedarray(js_env_t *env, js_typedarray_type_t type, size_t len, js_value_t *arraybuffer, size_t offset, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  jerry_typedarray_type_t type_name;

  switch (type) {
  case js_int8array:
    type_name = JERRY_TYPEDARRAY_INT8;
    break;
  case js_uint8array:
  default:
    type_name = JERRY_TYPEDARRAY_UINT8;
    break;
  case js_uint8clampedarray:
    type_name = JERRY_TYPEDARRAY_UINT8CLAMPED;
    break;
  case js_int16array:
    type_name = JERRY_TYPEDARRAY_INT16;
    break;
  case js_uint16array:
    type_name = JERRY_TYPEDARRAY_UINT16;
    break;
  case js_int32array:
    type_name = JERRY_TYPEDARRAY_INT32;
    break;
  case js_uint32array:
    type_name = JERRY_TYPEDARRAY_UINT32;
    break;
  case js_float16array:
#ifdef JERRY_TYPEDARRAY_FLOAT16
    type_name = JERRY_TYPEDARRAY_FLOAT16;
#else
    err = js_throw_error(env, NULL, "Unsupported operation");
    assert(err == 0);

    return -1;
#endif
    break;
  case js_float32array:
    type_name = JERRY_TYPEDARRAY_FLOAT32;
    break;
  case js_float64array:
    type_name = JERRY_TYPEDARRAY_FLOAT64;
    break;
  case js_bigint64array:
    type_name = JERRY_TYPEDARRAY_BIGINT64;
    break;
  case js_biguint64array:
    type_name = JERRY_TYPEDARRAY_BIGUINT64;
    break;
  }

  jerry_value_t typedarray = jerry_typedarray_with_buffer_span(type_name, js__value_from_abi(arraybuffer), offset, len);

  *result = js__value_to_abi(typedarray);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_create_dataview(js_env_t *env, size_t len, js_value_t *arraybuffer, size_t offset, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t dataview = jerry_dataview(js__value_from_abi(arraybuffer), offset, len);

  *result = js__value_to_abi(dataview);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_coerce_to_boolean(js_env_t *env, js_value_t *value, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t boolean = jerry_boolean(jerry_value_to_boolean(js__value_from_abi(value)));

  *result = js__value_to_abi(boolean);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_coerce_to_number(js_env_t *env, js_value_t *value, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t number = jerry_value_to_number(js__value_from_abi(value));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(number)) {
    if (env->depth) {
      env->exception = number;
    } else {
      js__uncaught_exception(env, number);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  *result = js__value_to_abi(number);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_coerce_to_string(js_env_t *env, js_value_t *value, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t string = jerry_value_to_string(js__value_from_abi(value));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(string)) {
    if (env->depth) {
      env->exception = string;
    } else {
      js__uncaught_exception(env, string);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  *result = js__value_to_abi(string);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_coerce_to_object(js_env_t *env, js_value_t *value, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t object = jerry_value_to_object(js__value_from_abi(value));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(object)) {
    if (env->depth) {
      env->exception = object;
    } else {
      js__uncaught_exception(env, object);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  *result = js__value_to_abi(object);

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_typeof(js_env_t *env, js_value_t *value, js_value_type_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_type_t type = jerry_value_type(js__value_from_abi(value));

  switch (type) {
  case JERRY_TYPE_UNDEFINED:
  default:
    *result = js_undefined;
    break;
  case JERRY_TYPE_NULL:
    *result = js_null;
    break;
  case JERRY_TYPE_BOOLEAN:
    *result = js_boolean;
    break;
  case JERRY_TYPE_NUMBER:
    *result = js_number;
    break;
  case JERRY_TYPE_STRING:
    *result = js_string;
    break;
  case JERRY_TYPE_SYMBOL:
    *result = js_symbol;
    break;
  case JERRY_TYPE_OBJECT:
    *result = jerry_object_has_native_ptr(js__value_from_abi(value), &js__external)
                ? js_external
                : js_object;
    break;
  case JERRY_TYPE_FUNCTION:
    *result = js_function;
    break;
  case JERRY_TYPE_BIGINT:
    *result = js_bigint;
    break;
  }

  return 0;
}

int
js_instanceof(js_env_t *env, js_value_t *object, js_value_t *constructor, bool *result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_binary_op(JERRY_BIN_OP_INSTANCEOF, js__value_from_abi(object), js__value_from_abi(constructor));

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  *result = jerry_value_to_boolean(value);

  jerry_value_free(value);

  return 0;
}

int
js_is_undefined(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_undefined(js__value_from_abi(value));

  return 0;
}

int
js_is_null(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_null(js__value_from_abi(value));

  return 0;
}

int
js_is_boolean(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_boolean(js__value_from_abi(value));

  return 0;
}

int
js_is_boolean_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_BOOLEAN;

  return 0;
}

int
js_is_number(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_number(js__value_from_abi(value));

  return 0;
}

int
js_is_number_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_NUMBER;

  return 0;
}

int
js_is_int32(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  if (jerry_value_is_number(js__value_from_abi(value))) {
    double integral, number = jerry_value_as_number(js__value_from_abi(value));

    *result = modf(number, &integral) == 0.0 && integral >= INT32_MIN && integral <= INT32_MAX;
  } else {
    *result = false;
  }

  return 0;
}

int
js_is_uint32(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  if (jerry_value_is_number(js__value_from_abi(value))) {
    double integral, number = jerry_value_as_number(js__value_from_abi(value));

    *result = modf(number, &integral) == 0.0 && integral >= 0.0 && integral <= UINT32_MAX;
  } else {
    *result = false;
  }

  return 0;
}

int
js_is_string(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_string(js__value_from_abi(value));

  return 0;
}

int
js_is_string_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_STRING;

  return 0;
}

int
js_is_symbol(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_symbol(js__value_from_abi(value));

  return 0;
}

int
js_is_symbol_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_SYMBOL;

  return 0;
}

int
js_is_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_object(js__value_from_abi(value));

  return 0;
}

int
js_is_function(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_function(js__value_from_abi(value));

  return 0;
}

int
js_is_async_function(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_async_function(js__value_from_abi(value));

  return 0;
}

int
js_is_generator_function(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_function_type(js__value_from_abi(value)) == JERRY_FUNCTION_TYPE_GENERATOR;

  return 0;
}

int
js_is_generator(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_GENERATOR;

  return 0;
}

int
js_is_arguments(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_ARGUMENTS;

  return 0;
}

int
js_is_array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_array(js__value_from_abi(value));

  return 0;
}

int
js_is_external(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_has_native_ptr(js__value_from_abi(value), &js__external);

  return 0;
}

int
js_is_wrapped(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_has_native_ptr(js__value_from_abi(value), &js__wrap);

  return 0;
}

int
js_is_delegate(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return 0;
}

int
js_is_bigint(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_bigint(js__value_from_abi(value));

  return 0;
}

int
js_is_bigint_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_BIGINT;

  return 0;
}

int
js_is_date(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_DATE;

  return 0;
}

int
js_is_regexp(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_REGEXP;

  return 0;
}

int
js_is_error(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_ERROR;

  return 0;
}

int
js_is_promise(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_promise(js__value_from_abi(value));

  return 0;
}

int
js_is_proxy(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_proxy(js__value_from_abi(value));

  return 0;
}

int
js_is_map(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_container_type(js__value_from_abi(value)) == JERRY_CONTAINER_TYPE_MAP;

  return 0;
}

int
js_is_map_iterator(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_iterator_type(js__value_from_abi(value)) == JERRY_ITERATOR_TYPE_MAP;

  return 0;
}

int
js_is_set(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_container_type(js__value_from_abi(value)) == JERRY_CONTAINER_TYPE_SET;

  return 0;
}

int
js_is_set_iterator(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_iterator_type(js__value_from_abi(value)) == JERRY_ITERATOR_TYPE_SET;

  return 0;
}

int
js_is_weak_map(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_container_type(js__value_from_abi(value)) == JERRY_CONTAINER_TYPE_WEAKMAP;

  return 0;
}

int
js_is_weak_set(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_container_type(js__value_from_abi(value)) == JERRY_CONTAINER_TYPE_WEAKSET;

  return 0;
}

int
js_is_weak_ref(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_WEAKREF;

  return 0;
}

int
js_is_arraybuffer(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_arraybuffer(js__value_from_abi(value));

  return 0;
}

int
js_is_detached_arraybuffer(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_arraybuffer(js__value_from_abi(value)) && jerry_arraybuffer_data(js__value_from_abi(value)) == NULL;

  return 0;
}

int
js_is_detachable_arraybuffer(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_arraybuffer(js__value_from_abi(value));

  return 0;
}

int
js_is_sharedarraybuffer(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_shared_arraybuffer(js__value_from_abi(value));

  return 0;
}

int
js_is_typedarray(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_typedarray(js__value_from_abi(value));

  return 0;
}

int
js_is_int8array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_INT8;

  return 0;
}

int
js_is_uint8array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_UINT8;

  return 0;
}

int
js_is_uint8clampedarray(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_UINT8CLAMPED;

  return 0;
}

int
js_is_int16array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_INT16;

  return 0;
}

int
js_is_uint16array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_UINT16;

  return 0;
}

int
js_is_int32array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_INT32;

  return 0;
}

int
js_is_uint32array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_UINT32;

  return 0;
}

int
js_is_float16array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

#ifdef JERRY_TYPEDARRAY_FLOAT16
  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_FLOAT16;
#else
  *result = false;
#endif

  return 0;
}

int
js_is_float32array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_FLOAT32;

  return 0;
}

int
js_is_float64array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_FLOAT64;

  return 0;
}

int
js_is_bigint64array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_BIGINT64;

  return 0;
}

int
js_is_biguint64array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_typedarray_type(js__value_from_abi(value)) == JERRY_TYPEDARRAY_BIGUINT64;

  return 0;
}

int
js_is_dataview(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_is_dataview(js__value_from_abi(value));

  return 0;
}

int
js_is_module_namespace(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_object_type(js__value_from_abi(value)) == JERRY_OBJECT_TYPE_MODULE_NAMESPACE;

  return 0;
}

int
js_get_object_type(js_env_t *env, js_value_t *value, js_object_type_t *result) {
  // Allow continuing even with a pending exception

  int err;

  bool is;

  // Classify by way of the individual predicates, in the order of precedence
  // documented for `js_object_type_t`, so that the two cannot drift apart. The
  // saving is in classifying with a single call, not in the predicates
  // themselves, which are all cheap.
#define V(type, predicate) \
  err = predicate(env, value, &is); \
  assert(err == 0); \
  if (is) { \
    *result = type; \
    return 0; \
  }

  V(js_array, js_is_array)
  V(js_arguments, js_is_arguments)
  V(js_date, js_is_date)
  V(js_regexp, js_is_regexp)
  V(js_error, js_is_error)
  V(js_promise, js_is_promise)
  V(js_proxy, js_is_proxy)
  V(js_generator, js_is_generator)
  V(js_map, js_is_map)
  V(js_set, js_is_set)
  V(js_map_iterator, js_is_map_iterator)
  V(js_set_iterator, js_is_set_iterator)
  V(js_weak_map, js_is_weak_map)
  V(js_weak_set, js_is_weak_set)
  V(js_weak_ref, js_is_weak_ref)
  V(js_arraybuffer, js_is_arraybuffer)
  V(js_sharedarraybuffer, js_is_sharedarraybuffer)
  V(js_typedarray, js_is_typedarray)
  V(js_dataview, js_is_dataview)
  V(js_module_namespace, js_is_module_namespace)
  V(js_boolean_object, js_is_boolean_object)
  V(js_number_object, js_is_number_object)
  V(js_string_object, js_is_string_object)
  V(js_symbol_object, js_is_symbol_object)
  V(js_bigint_object, js_is_bigint_object)
  V((js_object_type_t) js_external, js_is_external)
#undef V

  *result = (js_object_type_t) js_object;

  return 0;
}

int
js_strict_equals(js_env_t *env, js_value_t *a, js_value_t *b, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t value = jerry_binary_op(JERRY_BIN_OP_STRICT_EQUAL, js__value_from_abi(a), js__value_from_abi(b));

  *result = jerry_value_to_boolean(value);

  jerry_value_free(value);

  return 0;
}

int
js_get_continuation_snapshot(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_value_copy(env->continuation));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

// Snapshots are objects holding a non-writable data property per symbol, or
// `undefined` when empty. Only own data properties are ever defined and read,
// so no getter, setter, or other JavaScript can run.
static jerry_value_t
js__get_continuation_entry(jerry_value_t snapshot, jerry_value_t key) {
  if (!jerry_value_is_object(snapshot)) return jerry_undefined();

  return jerry_object_find_own(snapshot, key, snapshot, NULL);
}

static void
js__set_continuation_entry(jerry_value_t snapshot, jerry_value_t key, jerry_value_t value) {
  jerry_property_descriptor_t descriptor = {
    .flags = JERRY_PROP_IS_VALUE_DEFINED,
    .value = value,
  };

  jerry_value_free(jerry_object_define_own_prop(snapshot, key, &descriptor));
}

int
js_get_continuation_variable(js_env_t *env, js_value_t *symbol, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(js__get_continuation_entry(env->continuation, js__value_from_abi(symbol)));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

static jerry_value_t
js__create_continuation_snapshot(jerry_value_t previous, jerry_value_t key, jerry_value_t value) {
  jerry_value_t snapshot = jerry_object();

  uint32_t len = 0;

  if (jerry_value_is_object(previous)) {
    jerry_value_t keys = jerry_object_property_names(previous, JERRY_PROPERTY_FILTER_EXCLUDE_STRINGS);

    for (uint32_t i = 0, n = jerry_array_length(keys); i < n; i++) {
      jerry_value_t other = jerry_object_get_index(keys, i);

      if (other != key) {
        jerry_value_t entry = js__get_continuation_entry(previous, other);

        js__set_continuation_entry(snapshot, other, entry);

        jerry_value_free(entry);

        len++;
      }

      jerry_value_free(other);
    }

    jerry_value_free(keys);
  }

  if (!jerry_value_is_undefined(value)) {
    js__set_continuation_entry(snapshot, key, value);

    len++;
  }

  if (len == 0) {
    jerry_value_free(snapshot);

    return jerry_undefined();
  }

  return snapshot;
}

static void
js__open_continuation_scope(js_env_t *env, jerry_value_t snapshot, js_continuation_scope_t **result) {
  js_continuation_scope_t *scope = malloc(sizeof(js_continuation_scope_t));

  scope->parent = env->continuation_scope;
  scope->previous = env->continuation;

  env->continuation = snapshot;
  env->continuation_scope = scope;

  *result = scope;
}

int
js_open_continuation_scope(js_env_t *env, js_value_t *snapshot, js_continuation_scope_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  js__open_continuation_scope(env, jerry_value_copy(js__value_from_abi(snapshot)), result);

  return 0;
}

int
js_open_continuation_variable_scope(js_env_t *env, js_value_t *symbol, js_value_t *value, js_continuation_scope_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t snapshot = js__create_continuation_snapshot(env->continuation, js__value_from_abi(symbol), js__value_from_abi(value));

  js__open_continuation_scope(env, snapshot, result);

  return 0;
}

int
js_close_continuation_scope(js_env_t *env, js_continuation_scope_t *scope) {
  // Allow continuing even with a pending exception

  assert(env->continuation_scope == scope);

  js__enter(env);

  jerry_value_free(env->continuation);

  env->continuation = scope->previous;
  env->continuation_scope = scope->parent;

  free(scope);

  return 0;
}

int
js_get_global(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_current_realm());

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_get_object_global(js_env_t *env, js_value_t *object, js_value_t **result) {
  return js_get_null(env, result);
}

int
js_get_undefined(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_undefined());

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_get_null(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_null());

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_get_boolean(js_env_t *env, bool value, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_boolean(value));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_get_value_bool(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_to_boolean(js__value_from_abi(value));

  return 0;
}

int
js_get_value_int32(js_env_t *env, js_value_t *value, int32_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_as_int32(js__value_from_abi(value));

  return 0;
}

int
js_get_value_uint32(js_env_t *env, js_value_t *value, uint32_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_as_uint32(js__value_from_abi(value));

  return 0;
}

int
js_get_value_int64(js_env_t *env, js_value_t *value, int64_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  double number = jerry_value_as_number(js__value_from_abi(value));

  // A cast leaves anything out of range undefined, so the number is narrowed
  // here instead.
  if (!isfinite(number)) *result = 0;
  else if (number <= (double) INT64_MIN) *result = INT64_MIN;
  else if (number >= (double) INT64_MAX) *result = INT64_MAX;
  else *result = (int64_t) number;

  return 0;
}

int
js_get_value_double(js_env_t *env, js_value_t *value, double *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_value_as_number(js__value_from_abi(value));

  return 0;
}

int
js_get_value_bigint_int64(js_env_t *env, js_value_t *value, int64_t *result, bool *lossless) {
  // Allow continuing even with a pending exception

  js__enter(env);

  uint32_t digit_count = jerry_bigint_digit_count(js__value_from_abi(value));

  uint64_t digit = 0;
  bool negative = false;

  if (digit_count > 0) jerry_bigint_to_digits(js__value_from_abi(value), &digit, 1, &negative);

  *result = (int64_t) digit;

  if (negative) *result = -(*result);

  if (lossless) {
    if (digit_count > 1) {
      *lossless = false;
    } else if (negative) {
      *lossless = (digit <= (uint64_t) INT64_MAX + 1);
    } else {
      *lossless = (digit <= (uint64_t) INT64_MAX);
    }
  }

  return 0;
}

int
js_get_value_bigint_uint64(js_env_t *env, js_value_t *value, uint64_t *result, bool *lossless) {
  // Allow continuing even with a pending exception

  js__enter(env);

  uint32_t digit_count = jerry_bigint_digit_count(js__value_from_abi(value));

  uint64_t digit = 0;
  bool negative = false;

  if (digit_count > 0) jerry_bigint_to_digits(js__value_from_abi(value), &digit, 1, &negative);

  *result = digit;

  if (lossless) *lossless = !negative && digit_count <= 1;

  return 0;
}

int
js_get_value_bigint_words(js_env_t *env, js_value_t *value, int *sign, uint64_t *words, size_t len, size_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  uint32_t digit_count = jerry_bigint_digit_count(js__value_from_abi(value));

  if (words == NULL) {
    *result = (size_t) digit_count;

    return 0;
  }

  bool negative = false;

  jerry_bigint_to_digits(js__value_from_abi(value), words, (uint32_t) len, &negative);

  if (sign) *sign = negative ? 1 : 0;

  *result = (size_t) digit_count;

  return 0;
}
int
js_get_value_string_utf8(js_env_t *env, js_value_t *value, utf8_t *str, size_t len, size_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  if (str == NULL) {
    *result = jerry_string_size(js__value_from_abi(value), JERRY_ENCODING_UTF8);
  } else if (len != 0) {
    size_t written = jerry_string_to_buffer(js__value_from_abi(value), JERRY_ENCODING_UTF8, str, len);

    if (written < len) str[written] = '\0';

    if (result) *result = written;
  } else if (result) *result = 0;

  return 0;
}

int
js_get_value_string_utf16le(js_env_t *env, js_value_t *value, utf16_t *str, size_t len, size_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t string = js__value_from_abi(value);

  jerry_size_t utf8_len = jerry_string_size(string, JERRY_ENCODING_UTF8);

  utf8_t *utf8 = malloc(utf8_len);

  jerry_string_to_buffer(string, JERRY_ENCODING_UTF8, utf8, utf8_len);

  size_t utf16_len = utf16_length_from_utf8(utf8, utf8_len);

  if (str == NULL) {
    *result = utf16_len;
  } else if (len != 0) {
    utf16_t *utf16 = malloc(utf16_len * sizeof(utf16_t));

    utf8_convert_to_utf16le(utf8, utf8_len, utf16);

    size_t written = utf16_len < len ? utf16_len : len;

    memcpy(str, utf16, written * sizeof(utf16_t));

    if (written < len) str[written] = '\0';

    if (result) *result = written;

    free(utf16);
  } else if (result) *result = 0;

  free(utf8);

  return 0;
}

int
js_get_value_string_latin1(js_env_t *env, js_value_t *value, latin1_t *str, size_t len, size_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t string = js__value_from_abi(value);

  jerry_size_t utf8_len = jerry_string_size(string, JERRY_ENCODING_UTF8);

  utf8_t *utf8 = malloc(utf8_len);

  jerry_string_to_buffer(string, JERRY_ENCODING_UTF8, utf8, utf8_len);

  size_t latin1_len = latin1_length_from_utf8(utf8, utf8_len);

  if (str == NULL) {
    *result = latin1_len;
  } else if (len != 0) {
    latin1_t *latin1 = malloc(latin1_len);

    utf8_convert_to_latin1(utf8, utf8_len, latin1);

    size_t written = latin1_len < len ? latin1_len : len;

    memcpy(str, latin1, written);

    if (written < len) str[written] = '\0';

    if (result) *result = written;

    free(latin1);
  } else if (result) *result = 0;

  free(utf8);

  return 0;
}

int
js_get_value_external(js_env_t *env, js_value_t *value, void **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  js_finalizer_t *finalizer = jerry_object_get_native_ptr(js__value_from_abi(value), &js__external);

  *result = finalizer->data;

  return 0;
}

int
js_get_value_date(js_env_t *env, js_value_t *value, double *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_t number = jerry_value_to_number(js__value_from_abi(value));

  *result = jerry_value_as_number(number);

  jerry_value_free(number);

  return 0;
}

int
js_get_array_length(js_env_t *env, js_value_t *array, uint32_t *result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = jerry_array_length(js__value_from_abi(array));

  return 0;
}

int
js_get_array_elements(js_env_t *env, js_value_t *array, js_value_t **elements, size_t len, size_t offset, uint32_t *result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  uint32_t written = 0;

  env->depth++;

  for (uint32_t i = 0, n = len, j = offset, m = jerry_array_length(js__value_from_abi(array)); i < n && j < m; i++, j++) {
    jerry_value_t value = jerry_object_get_index(js__value_from_abi(array), j);

    if (env->depth == 1) js__run_microtasks(env);

    if (jerry_value_is_exception(value)) {
      env->depth--;

      if (env->depth) {
        env->exception = value;
      } else {
        js__uncaught_exception(env, value);

        js__stack_emptied(env);
      }

      return js__error(env);
    }

    elements[i] = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, elements[i]);

    written++;
  }

  env->depth--;

  if (env->depth == 0) js__stack_emptied(env);

  if (result) *result = written;

  return 0;
}

int
js_set_array_elements(js_env_t *env, js_value_t *array, js_value_t *const elements[], size_t len, size_t offset) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  for (uint32_t i = 0, n = len, j = offset; i < n; i++, j++) {
    jerry_value_t exception = jerry_object_set_index(js__value_from_abi(array), j, js__value_from_abi(elements[i]));

    if (env->depth == 1) js__run_microtasks(env);

    if (jerry_value_is_exception(exception)) {
      env->depth--;

      if (env->depth) {
        env->exception = exception;
      } else {
        js__uncaught_exception(env, exception);

        js__stack_emptied(env);
      }

      return js__error(env);
    }

    jerry_value_free(exception);
  }

  env->depth--;

  if (env->depth == 0) js__stack_emptied(env);

  return 0;
}

int
js_get_prototype(js_env_t *env, js_value_t *object, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  *result = js__value_to_abi(jerry_object_proto(js__value_from_abi(object)));

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_set_prototype(js_env_t *env, js_value_t *object, js_value_t *prototype) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_set_proto(js__value_from_abi(object), js__value_from_abi(prototype));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  jerry_value_free(value);

  return 0;
}

static int
js__set_integrity_level(js_env_t *env, js_value_t *object, const char *method) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t global = jerry_current_realm();

  jerry_value_t constructor = jerry_object_get_sz(global, "Object");

  jerry_value_free(global);

  if (jerry_value_is_exception(constructor)) {
    js__uncaught_exception(env, constructor);

    return js__error(env);
  }

  jerry_value_t function = jerry_object_get_sz(constructor, method);

  jerry_value_free(constructor);

  if (jerry_value_is_exception(function)) {
    js__uncaught_exception(env, function);

    return js__error(env);
  }

  jerry_value_t argv[1] = {js__value_from_abi(object)};

  env->depth++;

  jerry_value_t value = jerry_call(function, jerry_undefined(), argv, 1);

  jerry_value_free(function);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  jerry_value_free(value);

  return 0;
}

int
js_seal(js_env_t *env, js_value_t *object) {
  return js__set_integrity_level(env, object, "seal");
}

int
js_freeze(js_env_t *env, js_value_t *object) {
  return js__set_integrity_level(env, object, "freeze");
}

int
js_get_property_names(js_env_t *env, js_value_t *object, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_keys(js__value_from_abi(object));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(value);
  else {
    *result = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

int
js_get_filtered_property_names(js_env_t *env, js_value_t *object, js_key_collection_mode_t mode, js_property_filter_t property_filter, js_index_filter_t index_filter, js_key_conversion_mode_t key_conversion, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int filter = JERRY_PROPERTY_FILTER_ALL;

  if (mode == js_key_include_prototypes) {
    filter |= JERRY_PROPERTY_FILTER_TRAVERSE_PROTOTYPE_CHAIN;
  }

  if (property_filter & js_property_only_writable) {
    filter |= JERRY_PROPERTY_FILTER_EXCLUDE_NON_WRITABLE;
  }

  if (property_filter & js_property_only_enumerable) {
    filter |= JERRY_PROPERTY_FILTER_EXCLUDE_NON_ENUMERABLE;
  }

  if (property_filter & js_property_only_configurable) {
    filter |= JERRY_PROPERTY_FILTER_EXCLUDE_NON_CONFIGURABLE;
  }

  if (property_filter & js_property_skip_strings) {
    filter |= JERRY_PROPERTY_FILTER_EXCLUDE_STRINGS;
  }

  if (property_filter & js_property_skip_symbols) {
    filter |= JERRY_PROPERTY_FILTER_EXCLUDE_SYMBOLS;
  }

  if (index_filter == js_index_skip_indices) {
    filter |= JERRY_PROPERTY_FILTER_EXCLUDE_INTEGER_INDICES;
  }

  if (key_conversion == js_key_keep_numbers) {
    filter |= JERRY_PROPERTY_FILTER_INTEGER_INDICES_AS_NUMBER;
  }

  env->depth++;

  jerry_value_t value = jerry_object_property_names(js__value_from_abi(object), (jerry_property_filter_t) filter);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(value);
  else {
    *result = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

int
js_get_property(js_env_t *env, js_value_t *object, js_value_t *key, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_get(js__value_from_abi(object), js__value_from_abi(key));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(value);
  else {
    *result = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

int
js_has_property(js_env_t *env, js_value_t *object, js_value_t *key, bool *result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_has(js__value_from_abi(object), js__value_from_abi(key));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result) *result = jerry_value_is_true(value);

  jerry_value_free(value);

  return 0;
}

int
js_has_own_property(js_env_t *env, js_value_t *object, js_value_t *key, bool *result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_has_own(js__value_from_abi(object), js__value_from_abi(key));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result) *result = jerry_value_is_true(value);

  jerry_value_free(value);

  return 0;
}

int
js_set_property(js_env_t *env, js_value_t *object, js_value_t *key, js_value_t *value) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t exception = jerry_object_set(js__value_from_abi(object), js__value_from_abi(key), js__value_from_abi(value));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(exception)) {
    if (env->depth) {
      env->exception = exception;
    } else {
      js__uncaught_exception(env, exception);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  jerry_value_free(exception);

  return 0;
}

int
js_delete_property(js_env_t *env, js_value_t *object, js_value_t *key, bool *result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_delete(js__value_from_abi(object), js__value_from_abi(key));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result) *result = jerry_value_is_true(value);

  jerry_value_free(value);

  return 0;
}

int
js_get_named_property(js_env_t *env, js_value_t *object, const char *name, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_get_sz(js__value_from_abi(object), name);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(value);
  else {
    *result = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

int
js_has_named_property(js_env_t *env, js_value_t *object, const char *name, bool *result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_has_sz(js__value_from_abi(object), name);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result) *result = jerry_value_is_true(value);

  jerry_value_free(value);

  return 0;
}

int
js_set_named_property(js_env_t *env, js_value_t *object, const char *name, js_value_t *value) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t exception = jerry_object_set_sz(js__value_from_abi(object), name, js__value_from_abi(value));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(exception)) {
    if (env->depth) {
      env->exception = exception;
    } else {
      js__uncaught_exception(env, exception);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  jerry_value_free(exception);

  return 0;
}

int
js_delete_named_property(js_env_t *env, js_value_t *object, const char *name, bool *result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_delete_sz(js__value_from_abi(object), name);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result) *result = jerry_value_is_true(value);

  jerry_value_free(value);

  return 0;
}

int
js_get_element(js_env_t *env, js_value_t *object, uint32_t index, js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_get_index(js__value_from_abi(object), index);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(value);
  else {
    *result = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

int
js_has_element(js_env_t *env, js_value_t *object, uint32_t index, bool *result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t number = jerry_number(index);

  jerry_value_t key = jerry_value_to_string(number);

  jerry_value_free(number);

  jerry_value_t value = jerry_object_has(js__value_from_abi(object), key);

  jerry_value_free(key);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result) *result = jerry_value_is_true(value);

  jerry_value_free(value);

  return 0;
}

int
js_set_element(js_env_t *env, js_value_t *object, uint32_t index, js_value_t *value) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t exception = jerry_object_set_index(js__value_from_abi(object), index, js__value_from_abi(value));

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(exception)) {
    if (env->depth) {
      env->exception = exception;
    } else {
      js__uncaught_exception(env, exception);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  jerry_value_free(exception);

  return 0;
}

int
js_delete_element(js_env_t *env, js_value_t *object, uint32_t index, bool *result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->depth++;

  jerry_value_t value = jerry_object_delete_index(js__value_from_abi(object), index);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result) *result = jerry_value_is_true(value);

  jerry_value_free(value);

  return 0;
}

int
js_get_string_view(js_env_t *env, js_value_t *string, js_string_encoding_t *encoding, const void **str, size_t *len, js_string_view_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_size_t view_len = jerry_string_size(js__value_from_abi(string), JERRY_ENCODING_UTF8);

  js_string_view_t *view = malloc(sizeof(js_string_view_t) + view_len + 1);

  view->len = view_len;

  jerry_string_to_buffer(js__value_from_abi(string), JERRY_ENCODING_UTF8, view->value, view_len);

  if (encoding) *encoding = js_utf8;

  if (str) *str = view->value;

  if (len) *len = view->len;

  *result = view;

  return 0;
}

int
js_release_string_view(js_env_t *env, js_string_view_t *view) {
  // Allow continuing even with a pending exception

  free(view);

  return 0;
}

int
js_get_callback_info(js_env_t *env, const js_callback_info_t *info, size_t *argc, js_value_t *argv[], js_value_t **receiver, void **data) {
  // Allow continuing even with a pending exception

  js__enter(env);

  if (argv) {
    size_t i = 0, n = info->argc < *argc ? info->argc : *argc;

    for (; i < n; i++) {
      argv[i] = js__value_to_abi(info->argv[i]);
    }

    n = *argc;

    if (i < n) {
      js_value_t *undefined = js__value_to_abi(jerry_undefined());

      js__attach_to_handle_scope(env, env->scope, undefined);

      for (; i < n; i++) {
        argv[i] = undefined;
      }
    }
  }

  if (argc) *argc = info->argc;

  if (receiver) *receiver = js__value_to_abi(info->info->this_value);

  if (data) *data = info->callback->data;

  return 0;
}

int
js_get_typed_callback_info(const js_typed_callback_info_t *info, js_env_t **env, void **data) {
  // Allow continuing even with a pending exception

  if (env) *env = NULL;

  if (data) *data = NULL;

  return 0;
}

int
js_get_new_target(js_env_t *env, const js_callback_info_t *info, js_value_t **result) {
  // Allow continuing even with a pending exception

  *result = js__value_to_abi(info->info->new_target);

  return 0;
}

int
js_get_arraybuffer_info(js_env_t *env, js_value_t *arraybuffer, void **data, size_t *len) {
  // Allow continuing even with a pending exception

  js__enter(env);

  if (data) *data = jerry_arraybuffer_data(js__value_from_abi(arraybuffer));

  if (len) *len = jerry_arraybuffer_size(js__value_from_abi(arraybuffer));

  return 0;
}

int
js_get_sharedarraybuffer_info(js_env_t *env, js_value_t *sharedarraybuffer, void **data, size_t *len) {
  // Allow continuing even with a pending exception

  js__enter(env);

  if (data) *data = jerry_arraybuffer_data(js__value_from_abi(sharedarraybuffer));

  if (len) *len = jerry_arraybuffer_size(js__value_from_abi(sharedarraybuffer));

  return 0;
}

int
js_get_typedarray_info(js_env_t *env, js_value_t *typedarray, js_typedarray_type_t *type, void **data, size_t *len, js_value_t **arraybuffer, size_t *offset) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_length_t byte_offset, byte_len;

  jerry_value_t buffer = jerry_typedarray_buffer(js__value_from_abi(typedarray), &byte_offset, &byte_len);

  if (type) {
    switch (jerry_typedarray_type(js__value_from_abi(typedarray))) {
    case JERRY_TYPEDARRAY_UINT8:
    default:
      *type = js_uint8array;
      break;
    case JERRY_TYPEDARRAY_UINT8CLAMPED:
      *type = js_uint8clampedarray;
      break;
    case JERRY_TYPEDARRAY_INT8:
      *type = js_int8array;
      break;
    case JERRY_TYPEDARRAY_UINT16:
      *type = js_uint16array;
      break;
    case JERRY_TYPEDARRAY_INT16:
      *type = js_int16array;
      break;
    case JERRY_TYPEDARRAY_UINT32:
      *type = js_uint32array;
      break;
    case JERRY_TYPEDARRAY_INT32:
      *type = js_int32array;
      break;
#ifdef JERRY_TYPEDARRAY_FLOAT16
    case JERRY_TYPEDARRAY_FLOAT16:
      *type = js_float16array;
      break;
#endif
    case JERRY_TYPEDARRAY_FLOAT32:
      *type = js_float32array;
      break;
    case JERRY_TYPEDARRAY_FLOAT64:
      *type = js_float64array;
      break;
    case JERRY_TYPEDARRAY_BIGINT64:
      *type = js_bigint64array;
      break;
    case JERRY_TYPEDARRAY_BIGUINT64:
      *type = js_biguint64array;
      break;
    }
  }

  if (data) *data = jerry_arraybuffer_data(buffer) + byte_offset;

  if (len) *len = jerry_typedarray_length(js__value_from_abi(typedarray));

  if (arraybuffer == NULL) jerry_value_free(buffer);
  else {
    *arraybuffer = js__value_to_abi(buffer);

    js__attach_to_handle_scope(env, env->scope, *arraybuffer);
  }

  if (offset) *offset = byte_offset;

  return 0;
}

int
js_get_dataview_info(js_env_t *env, js_value_t *dataview, void **data, size_t *len, js_value_t **arraybuffer, size_t *offset) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_length_t byte_offset, byte_len;

  jerry_value_t buffer = jerry_dataview_buffer(js__value_from_abi(dataview), &byte_offset, &byte_len);

  if (data) *data = jerry_arraybuffer_data(buffer) + byte_offset;

  if (len) *len = byte_len;

  if (arraybuffer == NULL) jerry_value_free(buffer);
  else {
    *arraybuffer = js__value_to_abi(buffer);

    js__attach_to_handle_scope(env, env->scope, *arraybuffer);
  }

  if (offset) *offset = byte_offset;

  return 0;
}

static void
js__queue_microtask(js_env_t *env, jerry_value_t function) {
  jerry_value_t promise = jerry_promise();

  jerry_value_free(jerry_promise_resolve(promise, jerry_undefined()));

  jerry_value_t then = jerry_object_get_sz(promise, "then");

  jerry_value_free(jerry_call(then, promise, &function, 1));

  jerry_value_free(then);
  jerry_value_free(promise);
}

int
js_queue_microtask(js_env_t *env, js_value_t *function) {
  if (env->exception) return js__error(env);

  js__enter(env);

  js__queue_microtask(env, js__value_from_abi(function));

  if (env->depth == 0) js__run_microtasks(env);

  return 0;
}

static void
js__on_microtask_finalize(void *data, jerry_object_native_info_t *info) {
  free(data);
}

static const jerry_object_native_info_t js__microtask = {
  .free_cb = js__on_microtask_finalize,
};

static jerry_value_t
js__on_microtask_call(const jerry_call_info_t *info, const jerry_value_t argv[], const jerry_length_t argc) {
  js_microtask_t *task = jerry_object_get_native_ptr(info->function, &js__microtask);

  js_env_t *env = task->env;

  js_env_scope_t previous = js__enter(env);

  int err;

  js_handle_scope_t *scope;
  err = js_open_handle_scope(env, &scope);
  assert(err == 0);

  task->cb(env, task->data);

  // A microtask is not part of the call that queued it, so nothing is there to
  // receive its exceptions. Returning them would only reject the promise the
  // task was queued on, so report them as uncaught instead.
  if (env->exception) {
    jerry_value_t exception = env->exception;

    env->exception = 0;

    js__uncaught_exception(env, exception);
  }

  err = js_close_handle_scope(env, scope);
  assert(err == 0);

  js__exit(previous);

  return jerry_undefined();
}

int
js_queue_microtask_with_callback(js_env_t *env, js_task_cb cb, void *data) {
  if (env->exception) return js__error(env);

  js__enter(env);

  js_microtask_t *task = malloc(sizeof(js_microtask_t));

  task->env = env;
  task->cb = cb;
  task->data = data;

  jerry_value_t function = jerry_function_external(js__on_microtask_call);

  jerry_object_set_native_ptr(function, &js__microtask, task);

  js__queue_microtask(env, function);

  jerry_value_free(function);

  if (env->depth == 0) js__run_microtasks(env);

  return 0;
}

int
js_call_function(js_env_t *env, js_value_t *receiver, js_value_t *function, size_t argc, js_value_t *const argv[], js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t *args = malloc(argc * sizeof(jerry_value_t));

  for (size_t i = 0; i < argc; i++) {
    args[i] = js__value_from_abi(argv[i]);
  }

  env->depth++;

  jerry_value_t value = jerry_call(js__value_from_abi(function), js__value_from_abi(receiver), args, argc);

  free(args);

  if (env->depth == 1) js__run_microtasks(env);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(value);
  else {
    *result = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

int
js_call_function_with_checkpoint(js_env_t *env, js_value_t *receiver, js_value_t *function, size_t argc, js_value_t *const argv[], js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t *args = malloc(argc * sizeof(jerry_value_t));

  for (size_t i = 0; i < argc; i++) {
    args[i] = js__value_from_abi(argv[i]);
  }

  env->depth++;

  jerry_value_t value = jerry_call(js__value_from_abi(function), js__value_from_abi(receiver), args, argc);

  free(args);

  js__run_microtasks(env);

  env->depth--;

  // The call itself may have succeeded with the exception thrown at the
  // checkpoint after it, but the caller must still see it.
  if (env->exception) {
    jerry_value_free(value);

    if (env->depth == 0) js__stack_emptied(env);

    return js__error(env);
  }

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(value);
  else {
    *result = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

int
js_new_instance(js_env_t *env, js_value_t *constructor, size_t argc, js_value_t *const argv[], js_value_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t *args = malloc(argc * sizeof(jerry_value_t));

  for (size_t i = 0; i < argc; i++) {
    args[i] = js__value_from_abi(argv[i]);
  }

  env->depth++;

  jerry_value_t value = jerry_construct(js__value_from_abi(constructor), args, argc);

  free(args);

  env->depth--;

  if (jerry_value_is_exception(value)) {
    if (env->depth) {
      env->exception = value;
    } else {
      js__uncaught_exception(env, value);

      js__stack_emptied(env);
    }

    return js__error(env);
  }

  if (env->depth == 0) js__stack_emptied(env);

  if (result == NULL) jerry_value_free(value);
  else {
    *result = js__value_to_abi(value);

    js__attach_to_handle_scope(env, env->scope, *result);
  }

  return 0;
}

static inline void
js__threadsafe_queue_push(js_threadsafe_queue_t *queue, void *data) {
  if (queue->len == queue->capacity) {
    size_t capacity = queue->capacity ? queue->capacity << 1u : 16;

    void **resized = malloc(capacity * sizeof(void *));

    for (size_t i = 0; i < queue->len; i++) {
      resized[i] = queue->queue[(queue->head + i) & (queue->capacity - 1)];
    }

    free(queue->queue);

    queue->queue = resized;
    queue->capacity = capacity;
    queue->head = 0;
    queue->tail = queue->len;
  }

  queue->queue[queue->tail] = data;
  queue->tail = (queue->tail + 1) & (queue->capacity - 1);
  queue->len++;
}

static inline bool
js__threadsafe_queue_pop(js_threadsafe_queue_t *queue, void **result) {
  if (queue->len == 0) return false;

  void *data = queue->queue[queue->head];

  queue->head = (queue->head + 1) & (queue->capacity - 1);
  queue->len--;

  if (queue->capacity > 16 && queue->len <= queue->capacity / 4) {
    size_t capacity = queue->capacity >> 1u;

    void **resized = malloc(capacity * sizeof(void *));

    for (size_t i = 0; i < queue->len; i++) {
      resized[i] = queue->queue[(queue->head + i) & (queue->capacity - 1)];
    }

    free(queue->queue);

    queue->queue = resized;
    queue->capacity = capacity;
    queue->head = 0;
    queue->tail = queue->len;
  }

  *result = data;

  return true;
}

static void
js__free_threadsafe_function(js_threadsafe_function_t *function) {
  free(function->queue.queue);

  uv_mutex_destroy(&function->lock);

  uv_cond_destroy(&function->available);

  free(function);
}

static void
js__on_threadsafe_function_close(uv_handle_t *handle) {
  js_threadsafe_function_t *function = handle->data;

  js_env_t *env = function->env;

  uv_mutex_lock(&function->lock);

  js_threadsafe_queue_t queue = function->queue;

  function->queue = (js_threadsafe_queue_t) {NULL, 0, 0, 0, 0};

  uv_mutex_unlock(&function->lock);

  void *data;

  while (js__threadsafe_queue_pop(&queue, &data)) {
    if (function->cb) function->cb(NULL, NULL, function->context, data);
  }

  free(queue.queue);

  if (function->finalize_cb) {
    function->finalize_cb(env, function->context, function->finalize_hint);
  }

  js__enter(env);

  jerry_value_free(function->function);

  intrusive_list_remove(&env->threadsafe_functions, &function->list);

  uv_mutex_lock(&function->lock);

  function->state = js_threadsafe_function_closed;

  bool release = function->thread_count == 0;

  uv_mutex_unlock(&function->lock);

  if (release) js__free_threadsafe_function(function);

  js__release_handle(env);
}

static void
js__threadsafe_function_close(js_threadsafe_function_t *function) {
  if (function->handle_closing) return;

  function->handle_closing = true;

  uv_mutex_lock(&function->lock);

  if (function->state == js_threadsafe_function_open) function->state = js_threadsafe_function_closing;

  uv_cond_broadcast(&function->available);

  uv_mutex_unlock(&function->lock);

  uv_close((uv_handle_t *) &function->async, js__on_threadsafe_function_close);
}

static inline bool
js__threadsafe_function_call(js_threadsafe_function_t *function) {
  int err;

  js_env_t *env = function->env;

  void *data;

  uv_mutex_lock(&function->lock);

  bool popped = !function->aborted && js__threadsafe_queue_pop(&function->queue, &data);

  if (popped) uv_cond_signal(&function->available);

  bool drained = (function->aborted || function->queue.len == 0) && function->state != js_threadsafe_function_open;

  uv_mutex_unlock(&function->lock);

  if (popped) {
    js_handle_scope_t *scope;
    err = js_open_handle_scope(env, &scope);
    assert(err == 0);

    if (function->cb) {
      function->cb(env, js__value_to_abi(function->function), function->context, data);
    } else {
      js_value_t *receiver;
      err = js_get_undefined(env, &receiver);
      assert(err == 0);

      err = js_call_function(env, receiver, js__value_to_abi(function->function), 0, NULL, NULL);
      (void) err;
    }

    err = js_close_handle_scope(env, scope);
    assert(err == 0);
  }

  if (drained) js__threadsafe_function_close(function);

  return popped;
}

static inline void
js__threadsafe_function_signal(js_threadsafe_function_t *function) {
  int err;

  int state = atomic_fetch_or_explicit(&function->dispatch_state, js_threadsafe_function_pending, memory_order_acq_rel);

  if (state & js_threadsafe_function_running) {
    return;
  }

  err = uv_async_send(&function->async);
  assert(err == 0);
}

static inline void
js__threadsafe_function_dispatch(js_threadsafe_function_t *function) {
  bool done = false;

  int iterations = 1024;

  while (!done && --iterations >= 0) {
    atomic_store_explicit(&function->dispatch_state, js_threadsafe_function_running, memory_order_release);

    done = js__threadsafe_function_call(function) == false;

    if (atomic_exchange_explicit(&function->dispatch_state, js_threadsafe_function_idle, memory_order_acq_rel) != js_threadsafe_function_running) {
      done = false;
    }
  }

  if (!done && !function->handle_closing) js__threadsafe_function_signal(function);
}

static void
js__on_threadsafe_function_async(uv_async_t *handle) {
  js_threadsafe_function_t *function = handle->data;

  js__threadsafe_function_dispatch(function);
}

int
js_create_threadsafe_function(js_env_t *env, js_value_t *function, size_t queue_limit, size_t initial_thread_count, js_finalize_cb finalize_cb, void *finalize_hint, void *context, js_threadsafe_function_cb cb, js_threadsafe_function_t **result) {
  if (env->exception) return js__error(env);

  js__enter(env);

  int err;

  if (function == NULL && cb == NULL) {
    err = js_throw_error(env, NULL, "Either a function or a callback must be provided");
    assert(err == 0);

    return js__error(env);
  };

  if (initial_thread_count == 0) {
    err = js_throw_error(env, NULL, "Initial thread count must be greater than 0");
    assert(err == 0);

    return js__error(env);
  }

  if (env->closing) {
    err = js_throw_error(env, NULL, "Environment is being destroyed");
    assert(err == 0);

    return js__error(env);
  }

  js_threadsafe_function_t *threadsafe_function = malloc(sizeof(js_threadsafe_function_t));

  threadsafe_function->env = env;
  threadsafe_function->queue = (js_threadsafe_queue_t) {NULL, 0, 0, 0, 0};
  threadsafe_function->queue_limit = queue_limit;
  threadsafe_function->state = js_threadsafe_function_open;
  threadsafe_function->thread_count = initial_thread_count;
  threadsafe_function->aborted = false;
  threadsafe_function->handle_closing = false;
  threadsafe_function->context = context;
  threadsafe_function->finalize_cb = finalize_cb;
  threadsafe_function->finalize_hint = finalize_hint;
  threadsafe_function->cb = cb;

  atomic_init(&threadsafe_function->dispatch_state, js_threadsafe_function_idle);

  if (function) {
    threadsafe_function->function = jerry_value_copy(js__value_from_abi(function));
  } else {
    threadsafe_function->function = jerry_null();
  }

  err = uv_mutex_init(&threadsafe_function->lock);
  assert(err == 0);

  err = uv_cond_init(&threadsafe_function->available);
  assert(err == 0);

  err = uv_async_init(env->loop, &threadsafe_function->async, js__on_threadsafe_function_async);
  assert(err == 0);

  threadsafe_function->async.data = threadsafe_function;

  env->active_handles++;

  intrusive_list_prepend(&env->threadsafe_functions, &threadsafe_function->list);

  *result = threadsafe_function;

  return 0;
}

int
js_get_threadsafe_function_context(js_threadsafe_function_t *function, void **result) {
  // Allow continuing even with a pending exception

  *result = function->context;

  return 0;
}

int
js_call_threadsafe_function(js_threadsafe_function_t *function, void *data, js_threadsafe_function_call_mode_t mode) {
  uv_mutex_lock(&function->lock);

  while (function->state == js_threadsafe_function_open && function->queue_limit && function->queue.len >= function->queue_limit) {
    if (mode == js_threadsafe_function_nonblocking) {
      uv_mutex_unlock(&function->lock);

      return js_queue_full;
    }

    uv_cond_wait(&function->available, &function->lock);
  }

  if (function->state == js_threadsafe_function_open) {
    js__threadsafe_queue_push(&function->queue, data);

    js__threadsafe_function_signal(function);

    uv_mutex_unlock(&function->lock);

    return 0;
  }

  if (function->thread_count == 0) {
    uv_mutex_unlock(&function->lock);

    return js_invalid_state;
  }

  function->thread_count--;

  bool release = function->state == js_threadsafe_function_closed && function->thread_count == 0;

  uv_mutex_unlock(&function->lock);

  if (release) js__free_threadsafe_function(function);

  return js_closing;
}

int
js_acquire_threadsafe_function(js_threadsafe_function_t *function) {
  uv_mutex_lock(&function->lock);

  if (function->state != js_threadsafe_function_open) {
    uv_mutex_unlock(&function->lock);

    return js_closing;
  }

  function->thread_count++;

  uv_mutex_unlock(&function->lock);

  return 0;
}

int
js_release_threadsafe_function(js_threadsafe_function_t *function, js_threadsafe_function_release_mode_t mode) {
  uv_mutex_lock(&function->lock);

  if (function->thread_count == 0) {
    uv_mutex_unlock(&function->lock);

    return js_invalid_state;
  }

  function->thread_count--;

  if ((function->thread_count == 0 || mode == js_threadsafe_function_abort) && function->state == js_threadsafe_function_open) {
    function->state = js_threadsafe_function_closing;
    function->aborted = mode == js_threadsafe_function_abort;

    uv_cond_broadcast(&function->available);

    js__threadsafe_function_signal(function);
  }

  bool release = function->state == js_threadsafe_function_closed && function->thread_count == 0;

  uv_mutex_unlock(&function->lock);

  if (release) js__free_threadsafe_function(function);

  return 0;
}

int
js_ref_threadsafe_function(js_env_t *env, js_threadsafe_function_t *function) {
  // Allow continuing even with a pending exception

  uv_ref((uv_handle_t *) &function->async);

  return 0;
}

int
js_unref_threadsafe_function(js_env_t *env, js_threadsafe_function_t *function) {
  // Allow continuing even with a pending exception

  uv_unref((uv_handle_t *) &function->async);

  return 0;
}

int
js_add_teardown_callback(js_env_t *env, js_teardown_cb callback, void *data) {
  if (env->exception) return js__error(env);

  int err;

  if (env->destroying) {
    err = js_throw_error(env, NULL, "Teardown queue has already drained");
    assert(err == 0);

    return js__error(env);
  }

  intrusive_list_for_each(next, &env->teardown_queue.tasks) {
    js_teardown_task_t *task = intrusive_entry(next, js_teardown_task_t, list);

    if (task->type == js_immediate_teardown && task->immediate.cb == callback && task->data == data) {
      err = js_throw_error(env, NULL, "Teardown callback has already been registered");
      assert(err == 0);

      return js__error(env);
    }
  }

  js_teardown_task_t *task = malloc(sizeof(js_teardown_task_t));

  task->type = js_immediate_teardown;
  task->immediate.cb = callback;
  task->data = data;

  intrusive_list_prepend(&env->teardown_queue.tasks, &task->list);

  return 0;
}

int
js_remove_teardown_callback(js_env_t *env, js_teardown_cb callback, void *data) {
  if (env->exception) return js__error(env);

  int err;

  if (env->destroying) return 0;

  intrusive_list_for_each(next, &env->teardown_queue.tasks) {
    js_teardown_task_t *task = intrusive_entry(next, js_teardown_task_t, list);

    if (task->type == js_immediate_teardown && task->immediate.cb == callback && task->data == data) {
      intrusive_list_remove(&env->teardown_queue.tasks, &task->list);

      free(task);

      return 0;
    }
  }

  err = js_throw_error(env, NULL, "Teardown callback has not been registered");
  assert(err == 0);

  return js__error(env);
}

int
js_add_deferred_teardown_callback(js_env_t *env, js_deferred_teardown_cb callback, void *data, js_deferred_teardown_t **result) {
  if (env->exception) return js__error(env);

  int err;

  if (env->destroying) {
    err = js_throw_error(env, NULL, "Teardown queue has already drained");
    assert(err == 0);

    return js__error(env);
  }

  intrusive_list_for_each(next, &env->teardown_queue.tasks) {
    js_teardown_task_t *task = intrusive_entry(next, js_teardown_task_t, list);

    if (task->type == js_deferred_teardown && task->deferred.cb == callback && task->data == data) {
      err = js_throw_error(env, NULL, "Teardown callback has already been registered");
      assert(err == 0);

      return js__error(env);
    }
  }

  js_teardown_task_t *task = malloc(sizeof(js_teardown_task_t));

  task->type = js_deferred_teardown;
  task->deferred.cb = callback;
  task->deferred.handle.env = env;
  task->data = data;

  intrusive_list_prepend(&env->teardown_queue.tasks, &task->list);

  env->refs++;

  if (result) *result = &task->deferred.handle;

  return 0;
}

int
js_finish_deferred_teardown_callback(js_deferred_teardown_t *handle) {
  // Allow continuing even with a pending exception

  int err;

  js_env_t *env = handle->env;

  intrusive_list_for_each(next, &env->teardown_queue.tasks) {
    js_teardown_task_t *task = intrusive_entry(next, js_teardown_task_t, list);

    if (task->type == js_deferred_teardown && &task->deferred.handle == handle) {
      intrusive_list_remove(&env->teardown_queue.tasks, &task->list);

      if (--env->refs == 0 && env->destroying) {
        err = uv_async_send(&env->teardown);
        assert(err == 0);
      }

      free(task);

      return 0;
    }
  }

  return js_invalid_state;
}

int
js_throw(js_env_t *env, js_value_t *error) {
  if (env->exception) return js__error(env);

  js__enter(env);

  env->exception = jerry_throw_value(js__value_from_abi(error), false);

  return 0;
}

static inline int
js__vformat(char **result, size_t *size, const char *message, va_list args) {
  va_list args_copy;
  va_copy(args_copy, args);

  int res = vsnprintf(NULL, 0, message, args_copy);

  va_end(args_copy);

  if (res < 0) return res;

  *size = res + 1 /* NULL */;
  *result = malloc(*size);

  va_copy(args_copy, args);

  vsnprintf(*result, *size, message, args_copy);

  va_end(args_copy);

  return 0;
}

int
js_throw_error(js_env_t *env, const char *code, const char *message) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t error = jerry_error_sz(JERRY_ERROR_COMMON, message);

  if (code) {
    jerry_value_t value = jerry_string_sz(code);

    js__define_error_code(error, value);

    jerry_value_free(value);
  }

  env->exception = jerry_throw_value(error, true);

  return 0;
}

int
js_throw_verrorf(js_env_t *env, const char *code, const char *message, va_list args) {
  if (env->exception) return js__error(env);

  int err;

  size_t len;
  char *formatted;
  err = js__vformat(&formatted, &len, message, args);
  assert(err == 0);

  err = js_throw_error(env, code, formatted);

  free(formatted);

  return err;
}

int
js_throw_errorf(js_env_t *env, const char *code, const char *message, ...) {
  if (env->exception) return js__error(env);

  int err;

  va_list args;
  va_start(args, message);

  err = js_throw_verrorf(env, code, message, args);

  va_end(args);

  return err;
}

int
js_throw_type_error(js_env_t *env, const char *code, const char *message) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t error = jerry_error_sz(JERRY_ERROR_TYPE, message);

  if (code) {
    jerry_value_t value = jerry_string_sz(code);

    js__define_error_code(error, value);

    jerry_value_free(value);
  }

  env->exception = jerry_throw_value(error, true);

  return 0;
}

int
js_throw_type_verrorf(js_env_t *env, const char *code, const char *message, va_list args) {
  if (env->exception) return js__error(env);

  int err;

  size_t len;
  char *formatted;
  err = js__vformat(&formatted, &len, message, args);
  assert(err == 0);

  err = js_throw_type_error(env, code, formatted);

  free(formatted);

  return err;
}

int
js_throw_type_errorf(js_env_t *env, const char *code, const char *message, ...) {
  if (env->exception) return js__error(env);

  int err;

  va_list args;
  va_start(args, message);

  err = js_throw_type_verrorf(env, code, message, args);

  va_end(args);

  return err;
}

int
js_throw_range_error(js_env_t *env, const char *code, const char *message) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t error = jerry_error_sz(JERRY_ERROR_RANGE, message);

  if (code) {
    jerry_value_t value = jerry_string_sz(code);

    js__define_error_code(error, value);

    jerry_value_free(value);
  }

  env->exception = jerry_throw_value(error, true);

  return 0;
}

int
js_throw_range_verrorf(js_env_t *env, const char *code, const char *message, va_list args) {
  if (env->exception) return js__error(env);

  int err;

  size_t len;
  char *formatted;
  err = js__vformat(&formatted, &len, message, args);
  assert(err == 0);

  err = js_throw_range_error(env, code, formatted);

  free(formatted);

  return err;
}

int
js_throw_range_errorf(js_env_t *env, const char *code, const char *message, ...) {
  if (env->exception) return js__error(env);

  int err;

  va_list args;
  va_start(args, message);

  err = js_throw_range_verrorf(env, code, message, args);

  va_end(args);

  return err;
}

int
js_throw_syntax_error(js_env_t *env, const char *code, const char *message) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t error = jerry_error_sz(JERRY_ERROR_SYNTAX, message);

  if (code) {
    jerry_value_t value = jerry_string_sz(code);

    js__define_error_code(error, value);

    jerry_value_free(value);
  }

  env->exception = jerry_throw_value(error, true);

  return 0;
}

int
js_throw_syntax_verrorf(js_env_t *env, const char *code, const char *message, va_list args) {
  if (env->exception) return js__error(env);

  int err;

  size_t len;
  char *formatted;
  err = js__vformat(&formatted, &len, message, args);
  assert(err == 0);

  err = js_throw_syntax_error(env, code, formatted);

  free(formatted);

  return err;
}

int
js_throw_syntax_errorf(js_env_t *env, const char *code, const char *message, ...) {
  if (env->exception) return js__error(env);

  int err;

  va_list args;
  va_start(args, message);

  err = js_throw_syntax_verrorf(env, code, message, args);

  va_end(args);

  return err;
}

int
js_throw_reference_error(js_env_t *env, const char *code, const char *message) {
  if (env->exception) return js__error(env);

  js__enter(env);

  jerry_value_t error = jerry_error_sz(JERRY_ERROR_REFERENCE, message);

  if (code) {
    jerry_value_t value = jerry_string_sz(code);

    js__define_error_code(error, value);

    jerry_value_free(value);
  }

  env->exception = jerry_throw_value(error, true);

  return 0;
}

int
js_throw_reference_verrorf(js_env_t *env, const char *code, const char *message, va_list args) {
  if (env->exception) return js__error(env);

  int err;

  size_t len;
  char *formatted;
  err = js__vformat(&formatted, &len, message, args);
  assert(err == 0);

  err = js_throw_reference_error(env, code, formatted);

  free(formatted);

  return err;
}

int
js_throw_reference_errorf(js_env_t *env, const char *code, const char *message, ...) {
  if (env->exception) return js__error(env);

  int err;

  va_list args;
  va_start(args, message);

  err = js_throw_reference_verrorf(env, code, message, args);

  va_end(args);

  return err;
}

int
js_is_exception_pending(js_env_t *env, bool *result) {
  // Allow continuing even with a pending exception

  *result = env->exception != 0;

  return 0;
}

int
js_get_and_clear_last_exception(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  js__enter(env);

  js_value_t *exception;

  if (env->exception) {
    if (jerry_value_is_abort(env->exception)) env->terminating = false;

    exception = js__value_to_abi(jerry_exception_value(env->exception, true));
  } else {
    exception = js__value_to_abi(jerry_undefined());
  }

  env->exception = 0;

  *result = exception;

  js__attach_to_handle_scope(env, env->scope, *result);

  return 0;
}

int
js_fatal_exception(js_env_t *env, js_value_t *error) {
  // Allow continuing even with a pending exception

  if (env->callbacks.uncaught_exception == NULL) return 0;

  js__enter(env);

  jerry_value_free(env->exception);

  env->exception = 0;

  js__uncaught_exception(env, js__value_from_abi(error));

  return 0;
}

int
js_terminate_execution(js_env_t *env) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_value_free(env->exception);

  env->exception = jerry_throw_abort(jerry_error_sz(JERRY_ERROR_COMMON, "Execution terminated"), true);

  env->terminating = true;

  return 0;
}

int
js_adjust_external_memory(js_env_t *env, int64_t change_in_bytes, int64_t *result) {
  // Allow continuing even with a pending exception

  env->external_memory += change_in_bytes;

  if (result) *result = env->external_memory;

  return 0;
}

int
js_request_garbage_collection(js_env_t *env) {
  // Allow continuing even with a pending exception

  js__enter(env);

  jerry_heap_gc(JERRY_GC_PRESSURE_LOW);

  return 0;
}

int
js_enable_garbage_collection_tracking(js_env_t *env, const js_garbage_collection_tracking_options_t *options, void *data, js_garbage_collection_tracking_t **result) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

int
js_disable_garbage_collection_tracking(js_env_t *env, js_garbage_collection_tracking_t *tracking) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

int
js_get_heap_statistics(js_env_t *env, js_heap_statistics_t *result) {
  js__enter(env);

  int err;

  jerry_heap_stats_t stats;
  err = jerry_heap_stats(&stats);

  if (err != 1) {
    err = js_throw_error(env, NULL, "Unable to get heap statistics");
    assert(err == 0);

    return js__error(env);
  }

  result->total_heap_size = stats.size;
  result->used_heap_size = stats.allocated_bytes;

  if (result->version >= 1) {
    result->external_memory = env->external_memory;
  }

  return 0;
}

int
js_get_heap_space_statistics(js_env_t *env, js_heap_space_statistics_t statistics[], size_t len, size_t offset, size_t *result) {
  if (result) *result = 0;

  return 0;
}

int
js_create_inspector(js_env_t *env, js_inspector_t **result) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

int
js_destroy_inspector(js_env_t *env, js_inspector_t *inspector) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

int
js_on_inspector_response(js_env_t *env, js_inspector_t *inspector, js_inspector_message_cb cb, void *data) {
  return 0;
}

int
js_on_inspector_paused(js_env_t *env, js_inspector_t *inspector, js_inspector_paused_cb cb, void *data) {
  return 0;
}

int
js_connect_inspector(js_env_t *env, js_inspector_t *inspector) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

int
js_send_inspector_request(js_env_t *env, js_inspector_t *inspector, const char *message, size_t len) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

int
js_attach_context_to_inspector(js_env_t *env, js_inspector_t *inspector, js_context_t *context, const char *name, size_t len) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}

int
js_detach_context_from_inspector(js_env_t *env, js_inspector_t *inspector, js_context_t *context) {
  int err;

  err = js_throw_error(env, NULL, "Unsupported operation");
  assert(err == 0);

  return js__error(env);
}
