// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// The handful of PC/SC functions the helper needs.
//
// macOS ships these in PCSC.framework, but marks that framework's module as
// not importable from Swift. They are declared here instead, with the types
// macOS's own headers give them (LONG and DWORD are 32-bit there), and the
// tool links the framework itself.
#ifndef CPCSC_H
#define CPCSC_H
#include <stdint.h>

typedef int32_t SCARDCONTEXT;
typedef int32_t SCARDHANDLE;
typedef struct { uint32_t dwProtocol; uint32_t cbPciLength; } SCARD_IO_REQUEST;

int32_t SCardEstablishContext(uint32_t dwScope, const void *reserved1, const void *reserved2, SCARDCONTEXT *phContext);
int32_t SCardListReaders(SCARDCONTEXT hContext, const char *mszGroups, char *mszReaders, uint32_t *pcchReaders);
int32_t SCardConnect(SCARDCONTEXT hContext, const char *szReader, uint32_t dwShareMode, uint32_t dwPreferredProtocols,
                     SCARDHANDLE *phCard, uint32_t *pdwActiveProtocol);
int32_t SCardTransmit(SCARDHANDLE hCard, const SCARD_IO_REQUEST *pioSendPci, const uint8_t *pbSendBuffer, uint32_t cbSendLength,
                      SCARD_IO_REQUEST *pioRecvPci, uint8_t *pbRecvBuffer, uint32_t *pcbRecvLength);
int32_t SCardDisconnect(SCARDHANDLE hCard, uint32_t dwDisposition);
int32_t SCardReleaseContext(SCARDCONTEXT hContext);

// A reader's state, as macOS lays it out (packed, as in its pcsclite.h).
#pragma pack(1)
typedef struct {
    const char *szReader;
    void *pvUserData;
    uint32_t dwCurrentState;
    uint32_t dwEventState;
    uint32_t cbAtr;
    unsigned char rgbAtr[33];
} SCARD_READERSTATE;
#pragma pack()

int32_t SCardGetStatusChange(SCARDCONTEXT hContext, uint32_t dwTimeout, SCARD_READERSTATE *rgReaderStates, uint32_t cReaders);
int32_t SCardBeginTransaction(SCARDHANDLE hCard);
int32_t SCardEndTransaction(SCARDHANDLE hCard, uint32_t dwDisposition);

#endif
