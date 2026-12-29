#define NAPI_VERSION 8
#include <node_api.h>
#include <stdint.h>
#include <string.h>

static napi_value Hello(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value result;
    const char* msg = "NAPI_DINOFORGE_OK";
    if (napi_create_string_utf8(env, msg, strlen(msg), &result) != napi_ok) {
        return NULL;
    }
    return result;
}

static napi_value Add(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    if (napi_get_cb_info(env, info, &argc, args, NULL, NULL) != napi_ok || argc < 2) {
        napi_throw_type_error(env, NULL, "Expected two numbers");
        return NULL;
    }
    int32_t a = 0, b = 0;
    if (napi_get_value_int32(env, args[0], &a) != napi_ok ||
        napi_get_value_int32(env, args[1], &b) != napi_ok) {
        napi_throw_type_error(env, NULL, "Arguments must be int32");
        return NULL;
    }
    napi_value sum;
    if (napi_create_int32(env, a + b, &sum) != napi_ok) {
        return NULL;
    }
    return sum;
}

static napi_value Init(napi_env env, napi_value exports) {
    napi_property_descriptor descs[] = {
        { "hello", NULL, Hello, NULL, NULL, NULL, napi_default, NULL },
        { "add", NULL, Add, NULL, NULL, NULL, napi_default, NULL },
    };
    if (napi_define_properties(env, exports, 2, descs) != napi_ok) {
        return NULL;
    }
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
