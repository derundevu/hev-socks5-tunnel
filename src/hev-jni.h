/*
 ============================================================================
 Name        : hev-jni.h
 Author      : hev <r@hev.cc>
 Copyright   : Copyright (c) 2019 - 2023 hev
 Description : Java Native Interface
 ============================================================================
 */

#ifndef __HEV_JNI_H__
#define __HEV_JNI_H__

#ifdef ANDROID
#include <lwip/ip_addr.h>

int hev_jni_should_allow_connection (int protocol, const ip_addr_t *local_ip,
                                     u16_t local_port,
                                     const ip_addr_t *remote_ip,
                                     u16_t remote_port);
#endif

#endif /* __HEV_JNI_H__ */
