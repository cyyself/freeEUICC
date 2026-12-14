/* freeEUICC: a software eUICC (GSMA SGP.22), its C interface.
 *
 * Link with libfreeeuicc_host (cargo build --release -p freeeuicc-host:
 * target/release/libfreeeuicc_host.so or .a).  One card per process; the calls
 * may come from any thread, one at a time is served.
 */
#ifndef FREEEUICC_H
#define FREEEUICC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* freeeuicc_open: a new card gets the SGP.26 test identity (its EID and keys are
 * published), not an EID of its own under the SGP.26 test EUM. */
#define FREEEUICC_SGP26 1

/* The interfaces: the terminal (a phone, a PC/SC reader), two management hosts. */
#define FREEEUICC_TERMINAL 0
#define FREEEUICC_HOST_A 1
#define FREEEUICC_HOST_B 2

/* Open the card whose state is the directory state_dir (made if new; it holds
 * the card's keys).  log: 0 errors .. 3 debug, on standard error.  0, or -1
 * (the reason on standard error): a card is open in this process already, the
 * directory is the card of another process, its identity could not be loaded. */
int freeeuicc_open(const char *state_dir, int flags, int log);

/* Write what is not stored yet and close the card. */
void freeeuicc_close(void);

/* The ATR into out (at most max bytes): its length, 0 without a card. */
size_t freeeuicc_atr(uint8_t *out, size_t max);

/* A new session on an interface: the terminal's is a card reset (and a
 * terminal session then goes on, until freeeuicc_power_off). */
void freeeuicc_reset(int iface);

/* The terminal's session is over: it powered the card off. */
void freeeuicc_power_off(void);

/* One command APDU on an interface: the response APDU into out (at most max
 * bytes), its length; 0 without a card, for a bad interface, or a response
 * longer than max.  '61xx' and '6Cxx' come as a T=0 reader passes them. */
size_t freeeuicc_transceive(int iface, const uint8_t *capdu, size_t len, uint8_t *out, size_t max);

/* Write the file system's changes if they are due; call it now and then. */
void freeeuicc_tick(void);

/* Write what is not stored yet. */
void freeeuicc_flush(void);

/* The EID: 32 digits and a NUL into out (33 bytes).  0, or -1 without a card. */
/* (A panic of the card closes it: the calls then fail as without a card.) */
int freeeuicc_eid(char out[33]);

#ifdef __cplusplus
}
#endif

#endif
