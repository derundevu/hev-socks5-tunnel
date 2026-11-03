/*
 ============================================================================
 Name        : hev-jni.c
 Author      : hev <r@hev.cc>
 Copyright   : Copyright (c) 2019 - 2023 hev
 Description : Jave Native Interface
 ============================================================================
 */

#ifdef ANDROID

#include <errno.h>
#include <jni.h>
#include <pthread.h>
#include <stdatomic.h>

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <hev-task.h>
#include <hev-task-io.h>
#include <hev-task-mutex.h>

#include "hev-main.h"

#include "hev-jni.h"

/* clang-format off */
#ifndef PKGNAME
#define PKGNAME hev/htproxy
#endif
#ifndef CLSNAME
#define CLSNAME TProxyService
#endif
/* clang-format on */

#define STR(s) STR_ARG (s)
#define STR_ARG(c) #c
#define N_ELEMENTS(arr) (sizeof (arr) / sizeof ((arr)[0]))

typedef struct _ThreadData ThreadData;
typedef struct _OwnerCheckState OwnerCheckState;

struct _ThreadData
{
    char *path;
    int fd;
};

struct _OwnerCheckState
{
    int protocol;
    u16_t local_port;
    u16_t remote_port;
    int result;
    int uid;
    char local_addr[48];
    char remote_addr[48];
};

static atomic_int is_running;
static int thread_joinable;
static JavaVM *java_vm;
static pthread_t work_thread;
static pthread_mutex_t mutex;
static pthread_t owner_check_thread;
static pthread_mutex_t owner_check_mutex;
static pthread_cond_t owner_check_cond;
static HevTaskMutex owner_check_task_mutex;
static int owner_check_fds[2] = { -1, -1 };
static pthread_key_t current_jni_env;
static jobject service_instance;
static jmethodID should_allow_connection_method;
static jmethodID should_use_owner_check_method;
static jmethodID connection_owner_uid_method;
static int owner_check_enabled;
static int owner_check_thread_running;
static int owner_check_stop_requested;
static int owner_check_request_pending;
static OwnerCheckState owner_check_state;

static jboolean native_start_service (JNIEnv *env, jobject thiz,
                                      jstring config_path, jint fd);
static jboolean native_stop_service (JNIEnv *env, jobject thiz);
static jboolean native_is_running (JNIEnv *env, jobject thiz);
static jlongArray native_get_stats (JNIEnv *env, jobject thiz);
static JNIEnv *get_jni_env (void);
static void *owner_check_thread_handler (void *data);
static void stop_owner_check_thread (void);
static void release_owner_check (JNIEnv *env);

static JNINativeMethod native_methods[] = {
    { "TProxyStartService", "(Ljava/lang/String;I)Z",
      (void *)native_start_service },
    { "TProxyStopService", "()Z", (void *)native_stop_service },
    { "TProxyIsRunning", "()Z", (void *)native_is_running },
    { "TProxyGetStats", "()[J", (void *)native_get_stats },
};

static void
detach_current_thread (void *env)
{
    (*java_vm)->DetachCurrentThread (java_vm);
}

jint
JNI_OnLoad (JavaVM *vm, void *reserved)
{
    JNIEnv *env = NULL;
    jclass klass;
    jint res;

    java_vm = vm;
    res = (*vm)->GetEnv (vm, (void **)&env, JNI_VERSION_1_4);
    if (res != JNI_OK)
        return JNI_ERR;

    klass = (*env)->FindClass (env, STR (PKGNAME) "/" STR (CLSNAME));
    if (!klass)
        return JNI_ERR;
    res = (*env)->RegisterNatives (env, klass, native_methods,
                                   N_ELEMENTS (native_methods));
    (*env)->DeleteLocalRef (env, klass);
    if (res < 0)
        return JNI_ERR;

    pthread_key_create (&current_jni_env, detach_current_thread);
    pthread_mutex_init (&mutex, NULL);
    pthread_mutex_init (&owner_check_mutex, NULL);
    pthread_cond_init (&owner_check_cond, NULL);

    return JNI_VERSION_1_4;
}

static void *
thread_handler (void *data)
{
    ThreadData *tdata = data;

    hev_socks5_tunnel_main (tdata->path, tdata->fd);

    atomic_store_explicit (&is_running, 0, memory_order_release);

    free (tdata->path);
    free (tdata);

    return NULL;
}

static void *
owner_check_thread_handler (void *data)
{
    JNIEnv *env;

    env = get_jni_env ();

    pthread_mutex_lock (&owner_check_mutex);
    for (;;) {
        OwnerCheckState request;
        jboolean allowed;
        jint uid;
        char ready = 1;
        ssize_t size;
        jstring local_addr;
        jstring remote_addr;

        while (!owner_check_request_pending && !owner_check_stop_requested)
            pthread_cond_wait (&owner_check_cond, &owner_check_mutex);

        if (owner_check_stop_requested) {
            pthread_mutex_unlock (&owner_check_mutex);
            return NULL;
        }

        memcpy (&request, &owner_check_state, sizeof (request));
        owner_check_request_pending = 0;
        pthread_mutex_unlock (&owner_check_mutex);

        request.result = 0;
        request.uid = -1;
        local_addr = NULL;
        remote_addr = NULL;
        if (env && service_instance && should_allow_connection_method) {
            local_addr = (*env)->NewStringUTF (env, request.local_addr);
            if (local_addr)
                remote_addr = (*env)->NewStringUTF (env, request.remote_addr);
            if (local_addr && remote_addr) {
                allowed =
                    (*env)->CallBooleanMethod (env, service_instance,
                                               should_allow_connection_method,
                                               request.protocol, local_addr,
                                               (jint)request.local_port,
                                               remote_addr,
                                               (jint)request.remote_port);
                if ((*env)->ExceptionCheck (env)) {
                    (*env)->ExceptionClear (env);
                } else {
                    request.result = allowed ? 1 : 0;
                }
            }
            if (request.result && local_addr && remote_addr &&
                connection_owner_uid_method) {
                uid = (*env)->CallIntMethod (env, service_instance,
                                             connection_owner_uid_method,
                                             request.protocol, local_addr,
                                             (jint)request.local_port,
                                             remote_addr,
                                             (jint)request.remote_port);
                if ((*env)->ExceptionCheck (env))
                    (*env)->ExceptionClear (env);
                else if (uid >= 0)
                    request.uid = uid;
            }
            if ((*env)->ExceptionCheck (env))
                (*env)->ExceptionClear (env);
        }

        if (local_addr)
            (*env)->DeleteLocalRef (env, local_addr);
        if (remote_addr)
            (*env)->DeleteLocalRef (env, remote_addr);

        pthread_mutex_lock (&owner_check_mutex);
        owner_check_state.result = request.result;
        owner_check_state.uid = request.uid;
        pthread_mutex_unlock (&owner_check_mutex);

        do {
            size = send (owner_check_fds[1], &ready, sizeof (ready),
                         MSG_NOSIGNAL);
        } while (size < 0 && errno == EINTR);
        if (size != sizeof (ready))
            shutdown (owner_check_fds[1], SHUT_WR);

        pthread_mutex_lock (&owner_check_mutex);
    }
}

static JNIEnv *
get_jni_env (void)
{
    JNIEnv *env;

    env = pthread_getspecific (current_jni_env);
    if (env)
        return env;

    if ((*java_vm)->AttachCurrentThread (java_vm, &env, NULL) != JNI_OK)
        return NULL;

    pthread_setspecific (current_jni_env, env);
    return env;
}

static jboolean
native_start_service (JNIEnv *env, jobject thiz, jstring config_path, jint fd)
{
    const jbyte *bytes;
    ThreadData *tdata;
    jclass klass;
    int res;
    jboolean result = JNI_FALSE;

    pthread_mutex_lock (&mutex);

    if (atomic_load_explicit (&is_running, memory_order_acquire))
        goto exit;

    if (thread_joinable) {
        if (pthread_join (work_thread, NULL) != 0)
            goto exit;
        thread_joinable = 0;
    }
    release_owner_check (env);

    tdata = malloc (sizeof (ThreadData));
    if (!tdata)
        goto exit;
    tdata->fd = fd;

    bytes = (const jbyte *)(*env)->GetStringUTFChars (env, config_path, NULL);
    if (!bytes) {
        free (tdata);
        goto exit;
    }
    tdata->path = strdup ((const char *)bytes);
    (*env)->ReleaseStringUTFChars (env, config_path, (const char *)bytes);
    if (!tdata->path) {
        free (tdata);
        goto exit;
    }

    service_instance = (*env)->NewGlobalRef (env, thiz);
    if (!service_instance)
        goto free_data;
    klass = (*env)->GetObjectClass (env, thiz);
    if (!klass)
        goto free_data;
    should_use_owner_check_method =
        (*env)->GetMethodID (env, klass, "shouldUseTunConnectionOwnerCheck", "()Z");
    if (!(*env)->ExceptionCheck (env))
        should_allow_connection_method =
            (*env)->GetMethodID (env, klass, "shouldAllowTunConnection",
                                 "(ILjava/lang/String;ILjava/lang/String;I)Z");
    if (!(*env)->ExceptionCheck (env))
        connection_owner_uid_method =
            (*env)->GetMethodID (env, klass, "tunConnectionOwnerUid",
                                 "(ILjava/lang/String;ILjava/lang/String;I)I");
    (*env)->DeleteLocalRef (env, klass);
    if ((*env)->ExceptionCheck (env))
        goto free_data;
    owner_check_enabled =
        (*env)->CallBooleanMethod (env, thiz, should_use_owner_check_method);
    if ((*env)->ExceptionCheck (env))
        goto free_data;

    if (owner_check_enabled) {
        int nonblock = 1;

        if (socketpair (PF_LOCAL, SOCK_STREAM, 0, owner_check_fds) < 0)
            goto free_data;
        if (ioctl (owner_check_fds[0], FIONBIO, &nonblock) < 0)
            goto free_data;
        hev_task_mutex_init (&owner_check_task_mutex);
        res = pthread_create (&owner_check_thread, NULL,
                              owner_check_thread_handler, NULL);
        if (res == 0)
            owner_check_thread_running = 1;
        else
            goto free_data;
    }

    atomic_store_explicit (&is_running, 1, memory_order_release);
    res = pthread_create (&work_thread, NULL, thread_handler, tdata);
    if (res != 0) {
        atomic_store_explicit (&is_running, 0, memory_order_release);
        goto free_data;
    }

    thread_joinable = 1;
    result = JNI_TRUE;
    goto exit;
free_data:
    release_owner_check (env);
    free (tdata->path);
    free (tdata);
exit:
    pthread_mutex_unlock (&mutex);
    return result;
}

static jboolean
native_stop_service (JNIEnv *env, jobject thiz)
{
    int res = 0;

    pthread_mutex_lock (&mutex);

    if (thread_joinable) {
        if (atomic_load_explicit (&is_running, memory_order_acquire))
            hev_socks5_tunnel_quit ();
        res = pthread_join (work_thread, NULL);
        if (res != 0)
            goto exit;
        thread_joinable = 0;
    }

    atomic_store_explicit (&is_running, 0, memory_order_release);
    release_owner_check (env);
exit:
    pthread_mutex_unlock (&mutex);
    return res == 0 ? JNI_TRUE : JNI_FALSE;
}

static jboolean
native_is_running (JNIEnv *env, jobject thiz)
{
    return atomic_load_explicit (&is_running, memory_order_acquire) ? JNI_TRUE :
                                                                      JNI_FALSE;
}

static void
stop_owner_check_thread (void)
{
    if (!owner_check_thread_running)
        return;

    pthread_mutex_lock (&owner_check_mutex);
    owner_check_stop_requested = 1;
    pthread_cond_broadcast (&owner_check_cond);
    pthread_mutex_unlock (&owner_check_mutex);

    pthread_join (owner_check_thread, NULL);

    pthread_mutex_lock (&owner_check_mutex);
    owner_check_thread_running = 0;
    owner_check_stop_requested = 0;
    owner_check_request_pending = 0;
    memset (&owner_check_state, 0, sizeof (owner_check_state));
    pthread_mutex_unlock (&owner_check_mutex);
}

static void
release_owner_check (JNIEnv *env)
{
    /* The tunnel must be joined before releasing its callback worker/ref. */
    stop_owner_check_thread ();
    if (service_instance) {
        (*env)->DeleteGlobalRef (env, service_instance);
        service_instance = NULL;
    }
    if (owner_check_fds[0] >= 0) {
        close (owner_check_fds[0]);
        owner_check_fds[0] = -1;
    }
    if (owner_check_fds[1] >= 0) {
        close (owner_check_fds[1]);
        owner_check_fds[1] = -1;
    }
    owner_check_enabled = 0;
    should_use_owner_check_method = NULL;
    should_allow_connection_method = NULL;
    connection_owner_uid_method = NULL;
}

static jlongArray
native_get_stats (JNIEnv *env, jobject thiz)
{
    size_t tx_packets, rx_packets, tx_bytes, rx_bytes;
    jlongArray res;
    jlong array[4];

    hev_socks5_tunnel_stats (&tx_packets, &tx_bytes, &rx_packets, &rx_bytes);
    array[0] = tx_packets;
    array[1] = tx_bytes;
    array[2] = rx_packets;
    array[3] = rx_bytes;

    res = (*env)->NewLongArray (env, 4);
    (*env)->SetLongArrayRegion (env, res, 0, 4, array);

    return res;
}

void
hev_jni_cancel_owner_requests (void)
{
    /* The in-flight callback is drained before its session can finish. */
    owner_check_enabled = 0;
}

int
hev_jni_resolve_connection (int protocol, const ip_addr_t *local_ip,
                             u16_t local_port, const ip_addr_t *remote_ip,
                             u16_t remote_port, int *uid)
{
    OwnerCheckState request = { .result = 0, .uid = -1 };
    HevTask *task = hev_task_self ();
    char ready;
    ssize_t size;
    int result = 0;

    *uid = -1;
    if (!owner_check_enabled || !owner_check_thread_running)
        return owner_check_thread_running ? 0 : 1;
    if (!local_ip || !remote_ip)
        return 0;
    if (!ipaddr_ntoa_r (local_ip, request.local_addr, sizeof (request.local_addr)))
        return 0;
    if (!ipaddr_ntoa_r (remote_ip, request.remote_addr,
                        sizeof (request.remote_addr)))
        return 0;

    request.protocol = protocol;
    request.local_port = local_port;
    request.remote_port = remote_port;

    /*
     * Only session tasks enter here, never an lwIP callback. Serialize the
     * single worker mailbox cooperatively; Android's owner lookup runs on
     * its pthread and a socket notification wakes the waiting session.
     */
    hev_task_mutex_lock (&owner_check_task_mutex);
    if (!owner_check_enabled ||
        hev_task_add_fd (task, owner_check_fds[0], POLLIN) < 0)
        goto exit;

    pthread_mutex_lock (&owner_check_mutex);
    owner_check_state = request;
    owner_check_request_pending = 1;
    pthread_cond_signal (&owner_check_cond);
    pthread_mutex_unlock (&owner_check_mutex);

    do {
        size = hev_task_io_read (owner_check_fds[0], &ready, sizeof (ready),
                                 NULL, NULL);
    } while (size < 0 && errno == EINTR);
    hev_task_del_fd (task, owner_check_fds[0]);

    if (size == sizeof (ready)) {
        pthread_mutex_lock (&owner_check_mutex);
        result = owner_check_state.result;
        *uid = owner_check_state.uid;
        pthread_mutex_unlock (&owner_check_mutex);
    } else {
        /* A broken channel must not apply an old response to another flow. */
        owner_check_enabled = 0;
    }

exit:
    hev_task_mutex_unlock (&owner_check_task_mutex);
    return result;
}

#endif /* ANDROID */
