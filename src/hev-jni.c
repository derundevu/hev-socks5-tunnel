/*
 ============================================================================
 Name        : hev-jni.c
 Author      : hev <r@hev.cc>
 Copyright   : Copyright (c) 2019 - 2023 hev
 Description : Jave Native Interface
 ============================================================================
 */

#ifdef ANDROID

#include <jni.h>
#include <pthread.h>

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>

#include <lwip/ip_addr.h>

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
    char local_addr[48];
    char remote_addr[48];
};

static int is_working;
static JavaVM *java_vm;
static pthread_t work_thread;
static pthread_mutex_t mutex;
static pthread_t owner_check_thread;
static pthread_mutex_t owner_check_mutex;
static pthread_cond_t owner_check_cond;
static pthread_key_t current_jni_env;
static jobject service_instance;
static jmethodID should_allow_connection_method;
static jmethodID should_use_owner_check_method;
static int owner_check_enabled;
static int owner_check_thread_running;
static int owner_check_stop_requested;
static int owner_check_request_pending;
static int owner_check_response_pending;
static OwnerCheckState owner_check_state;

static void native_start_service (JNIEnv *env, jobject thiz, jstring conig_path,
                                  jint fd);
static void native_stop_service (JNIEnv *env, jobject thiz);
static jlongArray native_get_stats (JNIEnv *env, jobject thiz);
static JNIEnv *get_jni_env (void);
static void *owner_check_thread_handler (void *data);
static void stop_owner_check_thread (void);

static JNINativeMethod native_methods[] = {
    { "TProxyStartService", "(Ljava/lang/String;I)V",
      (void *)native_start_service },
    { "TProxyStopService", "()V", (void *)native_stop_service },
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

    java_vm = vm;
    if (JNI_OK != (*vm)->GetEnv (vm, (void **)&env, JNI_VERSION_1_4)) {
        return 0;
    }

    klass = (*env)->FindClass (env, STR (PKGNAME) "/" STR (CLSNAME));
    (*env)->RegisterNatives (env, klass, native_methods,
                             N_ELEMENTS (native_methods));
    (*env)->DeleteLocalRef (env, klass);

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

        request.result = 1;
        local_addr = NULL;
        remote_addr = NULL;
        if (env && service_instance && should_allow_connection_method) {
            local_addr = (*env)->NewStringUTF (env, request.local_addr);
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
        }

        if (local_addr)
            (*env)->DeleteLocalRef (env, local_addr);
        if (remote_addr)
            (*env)->DeleteLocalRef (env, remote_addr);

        pthread_mutex_lock (&owner_check_mutex);
        owner_check_state.result = request.result;
        owner_check_response_pending = 1;
        pthread_cond_broadcast (&owner_check_cond);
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

static void
native_start_service (JNIEnv *env, jobject thiz, jstring config_path, jint fd)
{
    const jbyte *bytes;
    ThreadData *tdata;
    jclass klass;
    int res;

    pthread_mutex_lock (&mutex);

    if (is_working)
        goto exit;

    if (service_instance) {
        (*env)->DeleteGlobalRef (env, service_instance);
        service_instance = NULL;
    }

    service_instance = (*env)->NewGlobalRef (env, thiz);
    klass = (*env)->GetObjectClass (env, thiz);
    should_use_owner_check_method =
        (*env)->GetMethodID (env, klass, "shouldUseTunConnectionOwnerCheck", "()Z");
    should_allow_connection_method =
        (*env)->GetMethodID (env, klass, "shouldAllowTunConnection",
                             "(ILjava/lang/String;ILjava/lang/String;I)Z");
    owner_check_enabled =
        should_use_owner_check_method
            ? (*env)->CallBooleanMethod (env, thiz, should_use_owner_check_method)
            : 0;
    (*env)->DeleteLocalRef (env, klass);

    if (owner_check_enabled && should_allow_connection_method &&
        !owner_check_thread_running) {
        owner_check_stop_requested = 0;
        owner_check_request_pending = 0;
        owner_check_response_pending = 0;
        res = pthread_create (&owner_check_thread, NULL,
                              owner_check_thread_handler, NULL);
        if (res == 0) {
            owner_check_thread_running = 1;
        } else {
            owner_check_enabled = 0;
        }
    }

    tdata = malloc (sizeof (ThreadData));
    tdata->fd = fd;

    bytes = (const jbyte *)(*env)->GetStringUTFChars (env, config_path, NULL);
    tdata->path = strdup ((const char *)bytes);
    (*env)->ReleaseStringUTFChars (env, config_path, (const char *)bytes);

    res = pthread_create (&work_thread, NULL, thread_handler, tdata);
    if (res != 0) {
        free (tdata->path);
        free (tdata);
        stop_owner_check_thread ();
        goto exit;
    }

    is_working = 1;
exit:
    pthread_mutex_unlock (&mutex);
}

static void
native_stop_service (JNIEnv *env, jobject thiz)
{
    pthread_mutex_lock (&mutex);

    if (!is_working)
        goto exit;

    hev_socks5_tunnel_quit ();
    pthread_join (work_thread, NULL);
    stop_owner_check_thread ();

    is_working = 0;
    if (service_instance) {
        (*env)->DeleteGlobalRef (env, service_instance);
        service_instance = NULL;
    }
    owner_check_enabled = 0;
    should_use_owner_check_method = NULL;
    should_allow_connection_method = NULL;
exit:
    pthread_mutex_unlock (&mutex);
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
    owner_check_response_pending = 0;
    memset (&owner_check_state, 0, sizeof (owner_check_state));
    pthread_mutex_unlock (&owner_check_mutex);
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

int
hev_jni_should_allow_connection (int protocol, const ip_addr_t *local_ip,
                                 u16_t local_port, const ip_addr_t *remote_ip,
                                 u16_t remote_port)
{
    char local_buf[48];
    char remote_buf[48];
    int result;

    if (!service_instance || !should_allow_connection_method)
        return 1;

    if (!owner_check_enabled)
        return 1;

    if (!local_ip || !remote_ip)
        return 1;

    if (!owner_check_thread_running)
        return 1;
    if (!ipaddr_ntoa_r (local_ip, local_buf, sizeof (local_buf)))
        return 1;
    if (!ipaddr_ntoa_r (remote_ip, remote_buf, sizeof (remote_buf)))
        return 1;

    pthread_mutex_lock (&owner_check_mutex);
    while ((owner_check_request_pending || owner_check_response_pending) &&
           !owner_check_stop_requested)
        pthread_cond_wait (&owner_check_cond, &owner_check_mutex);

    owner_check_state.protocol = protocol;
    owner_check_state.local_port = local_port;
    owner_check_state.remote_port = remote_port;
    memcpy (owner_check_state.local_addr, local_buf, sizeof (local_buf));
    memcpy (owner_check_state.remote_addr, remote_buf, sizeof (remote_buf));
    owner_check_request_pending = 1;
    owner_check_response_pending = 0;
    pthread_cond_broadcast (&owner_check_cond);

    while (!owner_check_response_pending && !owner_check_stop_requested)
        pthread_cond_wait (&owner_check_cond, &owner_check_mutex);

    result = owner_check_stop_requested ? 1 : owner_check_state.result;
    owner_check_response_pending = 0;
    pthread_mutex_unlock (&owner_check_mutex);

    return result ? 1 : 0;
}

#endif /* ANDROID */
