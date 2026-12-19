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
extern int hwgForward(int handle, struct go_string target, const unsigned char *secret, int secret_len);
extern int hwgForwardStatus(int handle, int local_port);
extern int hwgProbe(int handle, struct go_string target, int timeout_ms);
extern int64_t hwgLastHandshake(int handle);
extern int hwgBindUpdate(int handle);
extern void hwgStop(int handle);
extern char *hwgGeneratePrivateKey(void);
extern char *hwgPublicKey(struct go_string private_key);

#define JNI_NAME(name) Java_com_m57_hermescontrol_wireguard_WireGuardNative_##name
#define FORWARD_SECRET_SIZE 32

static int borrow(JNIEnv *env, jstring value, struct go_string *out, const char **chars)
{
	*chars = NULL;
	if (value == NULL)
		return 0;
	*chars = (*env)->GetStringUTFChars(env, value, 0);
	if (*chars == NULL)
		return 0;
	out->str = *chars;
	out->n = (*env)->GetStringUTFLength(env, value);
	return 1;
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
	const char *settings_chars = NULL, *addresses_chars = NULL, *dns_chars = NULL;
	struct go_string settings_str, addresses_str, dns_str;
	if (!borrow(env, settings, &settings_str, &settings_chars))
		return -1;
	if (!borrow(env, addresses, &addresses_str, &addresses_chars)) {
		(*env)->ReleaseStringUTFChars(env, settings, settings_chars);
		return -1;
	}
	if (!borrow(env, dns, &dns_str, &dns_chars)) {
		(*env)->ReleaseStringUTFChars(env, settings, settings_chars);
		(*env)->ReleaseStringUTFChars(env, addresses, addresses_chars);
		return -1;
	}
	int ret = hwgStart(settings_str, addresses_str, dns_str, mtu);
	(*env)->ReleaseStringUTFChars(env, settings, settings_chars);
	(*env)->ReleaseStringUTFChars(env, addresses, addresses_chars);
	(*env)->ReleaseStringUTFChars(env, dns, dns_chars);
	return ret;
}

JNIEXPORT jint JNICALL JNI_NAME(forward)(JNIEnv *env, jclass c, jint handle, jstring target, jbyteArray secret)
{
	const char *target_chars = NULL;
	struct go_string target_str;
	unsigned char secret_bytes[FORWARD_SECRET_SIZE];
	jsize secret_len;

	if (!borrow(env, target, &target_str, &target_chars))
		return -1;
	if (secret == NULL) {
		(*env)->ReleaseStringUTFChars(env, target, target_chars);
		return -1;
	}
	secret_len = (*env)->GetArrayLength(env, secret);
	if (secret_len != FORWARD_SECRET_SIZE) {
		(*env)->ReleaseStringUTFChars(env, target, target_chars);
		return -1;
	}
	(*env)->GetByteArrayRegion(env, secret, 0, secret_len, (jbyte *)secret_bytes);
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ReleaseStringUTFChars(env, target, target_chars);
		return -1;
	}
	int ret = hwgForward(handle, target_str, secret_bytes, (int)secret_len);
	(*env)->ReleaseStringUTFChars(env, target, target_chars);
	return ret;
}

JNIEXPORT jint JNICALL JNI_NAME(forwardStatus)(JNIEnv *env, jclass c, jint handle, jint local_port)
{
	return hwgForwardStatus(handle, local_port);
}

JNIEXPORT jint JNICALL JNI_NAME(probe)(JNIEnv *env, jclass c, jint handle, jstring target, jint timeout_ms)
{
	const char *target_chars = NULL;
	struct go_string target_str;
	if (!borrow(env, target, &target_str, &target_chars))
		return -1;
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
	const char *key_chars = NULL;
	struct go_string key_str;
	if (!borrow(env, private_key, &key_str, &key_chars))
		return NULL;
	jstring ret = take(env, hwgPublicKey(key_str));
	(*env)->ReleaseStringUTFChars(env, private_key, key_chars);
	return ret;
}
