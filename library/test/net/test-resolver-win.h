//  Windows: the client is built with the names of test-resolver.cpp instead of getaddrinfo(). The header is included
//  before everything else (/FI), so that the system declarations are read first
#include <winsock2.h>
#include <ws2tcpip.h>

#ifdef __cplusplus
extern "C"
#endif
int test_getaddrinfo (const char* host, const char* port, const struct addrinfo* hints, struct addrinfo** list);

#define getaddrinfo test_getaddrinfo
