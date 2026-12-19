// SPDX-License-Identifier: Apache-2.0
//
// JNI entry points for com.m57.hermescontrol.wireguard.WireGuardNative.
// Modelled on wireguard-android's tunnel/tools/libwg-go/jni.c.

//go:build android

#include <jni.h>
#include <stdint.h>
#include <stdlib.h>

struct go_string { const char *str; long n; };
extern int hwgStart(struct go_string settings, struct go_string addresses, struct go_string dns, int mtu);
extern int hwgForward(int handle, struct go_string target);
extern int hwgProbe(int handle, struct go_string target, int timeout_ms);
extern int64_t hwgLastHandshake(int handle);
extern int hwgBindUpdate(int handle);
extern void hwgStop(int handle);
extern char *hwgGeneratePrivateKey(void);
extern char *hwgPublicKey(struct go_string private_key);

#define JNI_NAME(name) Java_com_m57_hermescontrol_wireguard_WireGuardNative_##name

static struct go_string borrow(JNIEnv *env, jstring value, const char **chars)
{
	*chars = (*env)->GetStringUTFChars(env, value, 0);
	return (struct go_string){ .str = *chars, .n = (*env)->GetStringUTFLength(env, value) };
}

static jstring take(JNIEnv *env, char *value)
{
	jstring ret;
	if (!value)
		return NULL;
	ret = (*env)->NewStringUTF(env, value);
	free(value);
	return ret;
}

JNIEXPORT jint JNICALL JNI_NAME(start)(JNIEnv *env, jclass c, jstring settings, jstring addresses, jstring dns, jint mtu)
{
	const char *settings_chars, *addresses_chars, *dns_chars;
	struct go_string settings_str = borrow(env, settings, &settings_chars);
	struct go_string addresses_str = borrow(env, addresses, &addresses_chars);
	struct go_string dns_str = borrow(env, dns, &dns_chars);
	int ret = hwgStart(settings_str, addresses_str, dns_str, mtu);
	(*env)->ReleaseStringUTFChars(env, settings, settings_chars);
	(*env)->ReleaseStringUTFChars(env, addresses, addresses_chars);
	(*env)->ReleaseStringUTFChars(env, dns, dns_chars);
	return ret;
}

JNIEXPORT jint JNICALL JNI_NAME(forward)(JNIEnv *env, jclass c, jint handle, jstring target)
{
	const char *target_chars;
	struct go_string target_str = borrow(env, target, &target_chars);
	int ret = hwgForward(handle, target_str);
	(*env)->ReleaseStringUTFChars(env, target, target_chars);
	return ret;
}

JNIEXPORT jint JNICALL JNI_NAME(probe)(JNIEnv *env, jclass c, jint handle, jstring target, jint timeout_ms)
{
	const char *target_chars;
	struct go_string target_str = borrow(env, target, &target_chars);
	int ret = hwgProbe(handle, target_str, timeout_ms);
	(*env)->ReleaseStringUTFChars(env, target, target_chars);
	return ret;
}

JNIEXPORT jlong JNICALL JNI_NAME(lastHandshake)(JNIEnv *env, jclass c, jint handle)
{
	return hwgLastHandshake(handle);
}

JNIEXPORT jint JNICALL JNI_NAME(bindUpdate)(JNIEnv *env, jclass c, jint handle)
{
	return hwgBindUpdate(handle);
}

JNIEXPORT void JNICALL JNI_NAME(stop)(JNIEnv *env, jclass c, jint handle)
{
	hwgStop(handle);
}

JNIEXPORT jstring JNICALL JNI_NAME(generatePrivateKey)(JNIEnv *env, jclass c)
{
	return take(env, hwgGeneratePrivateKey());
}

JNIEXPORT jstring JNICALL JNI_NAME(publicKey)(JNIEnv *env, jclass c, jstring private_key)
{
	const char *key_chars;
	struct go_string key_str = borrow(env, private_key, &key_chars);
	jstring ret = take(env, hwgPublicKey(key_str));
	(*env)->ReleaseStringUTFChars(env, private_key, key_chars);
	return ret;
}
