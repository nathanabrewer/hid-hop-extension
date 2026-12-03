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

#endif
