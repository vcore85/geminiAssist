#ifndef GEMINI_PCLI_IOS_H
#define GEMINI_PCLI_IOS_H

#ifdef __cplusplus
extern "C" {
#endif

/* Process-lifetime, immutable strings. Capabilities is a JSON array of strings.
 * Unsupported features (notably REALITY, QUIC, Mesh and XHTTP) are absent. */
const char* ga_pcli_version(void);
const char* ga_pcli_capabilities(void);

/* 0 means the worker was started, not that the listener is ready.
 * Negative errno on immediate errors; check ready/running for async state.
 * Copies both paths. The config and read-only CA bundle belong to the caller. */
int ga_pcli_start(const char* config_path, const char* ca_file);
/* 1 once the loopback listener is serving, 0 during startup/after stop, or
 * negative errno for an asynchronous startup/runtime failure. */
int ga_pcli_ready(void);
/* Nonblocking signal, safe while a worker is starting; does not join/reset. */
void ga_pcli_request_stop(void);
/* Request stop and join the worker. 0 if already stopped. */
int ga_pcli_stop(void);
/* 1 while the worker owns the core, including startup/teardown, otherwise 0. */
int ga_pcli_running(void);
/* Empty string on success, redacted diagnostic on failure (including busy).
 * NULL only on allocation failure. Release non-NULL values with ga_pcli_free. */
char* ga_pcli_check(const char* config_path);
void ga_pcli_free(char* text);

#ifdef __cplusplus
}
#endif
#endif
