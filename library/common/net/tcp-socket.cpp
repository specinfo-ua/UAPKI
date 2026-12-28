/*
 * Copyright (c) 2026, The UAPKI Project Authors.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
 * IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "tcp-socket.h"
#include <algorithm>


using namespace std;


namespace UapkiNS {

namespace Net {


static const SocketHandle NO_SOCKET = (SocketHandle)-1;

//  The addresses of a name are tried one after another: the next one also while the previous one is silent (the idea of
//  RFC 8305). A silent address does not take all the time of the request
static const int NEXT_ADDRESS_MS = 300;
static const size_t MAX_ADDRESSES = 8;

static const size_t MAX_CALL_SIZE = 1024 * 1024;    //  of one send() or recv(): the size is int in Windows


#ifdef _WIN32

bool startSockets (void)
{
    WSADATA data;
    return (WSAStartup(MAKEWORD(2, 2), &data) == 0);
}

void stopSockets (void)
{
    WSACleanup();
}

static void close_socket (const SocketHandle handle)
{
    closesocket(handle);
}

static bool set_nonblocking (const SocketHandle handle)
{
    u_long yes = 1;
    return (ioctlsocket(handle, FIONBIO, &yes) == 0);
}

static bool is_waiting_needed (void)
{
    return (WSAGetLastError() == WSAEWOULDBLOCK);
}

//  WSAPoll() did not report a refused connection in Windows before 10 version 2004, select() reports it as an exception
static vector<bool> wait_sockets (
        const vector<SocketHandle>& handles,
        const bool forWriting,
        const int timeoutMs
)
{
    fd_set ready, failed;
    FD_ZERO(&ready);
    FD_ZERO(&failed);
    for (const auto& it : handles) {
        FD_SET(it, &ready);
        FD_SET(it, &failed);
    }
    struct timeval timeout = { timeoutMs / 1000, (timeoutMs % 1000) * 1000 };
    const int count = select(0, forWriting ? nullptr : &ready, forWriting ? &ready : nullptr, &failed, &timeout);

    vector<bool> rv;
    for (const auto& it : handles) {
        rv.push_back((count > 0) && (FD_ISSET(it, &ready) || FD_ISSET(it, &failed)));
    }
    return rv;
}   //  wait_sockets

#else

bool startSockets (void)
{
    return true;
}

void stopSockets (void)
{
}

static void close_socket (const SocketHandle handle)
{
    close(handle);
}

static bool set_nonblocking (const SocketHandle handle)
{
    //  A program the application starts must not get the connection
    return (fcntl(handle, F_SETFL, O_NONBLOCK) == 0) && (fcntl(handle, F_SETFD, FD_CLOEXEC) == 0);
}

static bool is_waiting_needed (void)
{
    return (errno == EWOULDBLOCK) || (errno == EINPROGRESS) || (errno == EINTR);
}

static vector<bool> wait_sockets (
        const vector<SocketHandle>& handles,
        const bool forWriting,
        const int timeoutMs
)
{
    vector<struct pollfd> fds;
    for (const auto& it : handles) {
        fds.push_back(pollfd{ it, (short)(forWriting ? POLLOUT : POLLIN), 0 });
    }
    const int count = poll(fds.data(), (nfds_t)fds.size(), timeoutMs);

    vector<bool> rv;
    for (const auto& it : fds) {
        rv.push_back((count > 0) && (it.revents != 0));
    }
    return rv;
}   //  wait_sockets

#endif

//  A connection the server has closed must give an error, not the signal SIGPIPE
#ifdef MSG_NOSIGNAL
static const int SEND_FLAGS = MSG_NOSIGNAL;
#else
static const int SEND_FLAGS = 0;
#endif

static void set_option (
        const SocketHandle handle,
        const int level,
        const int option
)
{
    const int yes = 1;
    setsockopt(handle, level, option, (const char*)&yes, sizeof(yes));
}   //  set_option

static bool is_connected (
        const SocketHandle handle
)
{
    int error = 0;
    socklen_t size = sizeof(error);
    return (getsockopt(handle, SOL_SOCKET, SO_ERROR, (char*)&error, &size) == 0) && (error == 0);
}   //  is_connected

//  Without a handle if the connection has failed at once (there is no IPv6 network, for instance)
static TcpSocket start_connection (
        const Address& address
)
{
    TcpSocket rv(::socket(address.family, SOCK_STREAM, IPPROTO_TCP));
    if (rv.handle() == NO_SOCKET) return rv;

#ifdef SO_NOSIGPIPE
    set_option(rv.handle(), SOL_SOCKET, SO_NOSIGPIPE);
#endif
    //  The small records of a TLS handshake go without a delay
    set_option(rv.handle(), IPPROTO_TCP, TCP_NODELAY);
    if (!set_nonblocking(rv.handle())) return TcpSocket(NO_SOCKET);

    const int ret = connect(rv.handle(), (const struct sockaddr*)address.sockaddr.data(), (socklen_t)address.sockaddr.size());
    return ((ret == 0) || is_waiting_needed()) ? std::move(rv) : TcpSocket(NO_SOCKET);
}   //  start_connection


TcpSocket connectTo (
        const string& host,
        const uint16_t port,
        const Waiting& waiting
)
{
    const vector<Address> addresses = resolveName(host, port, waiting);
    const size_t count = min(addresses.size(), MAX_ADDRESSES);
    vector<TcpSocket> sockets;
    size_t started = 0;
    auto next_start = chrono::steady_clock::now();

    for (;;) {
        if ((started < count) && (sockets.empty() || (chrono::steady_clock::now() >= next_start))) {
            TcpSocket socket = start_connection(addresses[started++]);
            if (socket.handle() == NO_SOCKET) continue;

            sockets.push_back(std::move(socket));
            next_start = chrono::steady_clock::now() + chrono::milliseconds(NEXT_ADDRESS_MS);
        }
        if (sockets.empty()) throw Failure(Error::CONNECT);

        vector<SocketHandle> handles;
        for (const auto& it : sockets) {
            handles.push_back(it.handle());
        }
        const vector<bool> ready = wait_sockets(handles, true, waiting.partMs());
        for (size_t i = sockets.size(); i-- > 0; ) {
            if (!ready[i]) continue;
            if (is_connected(sockets[i].handle())) return std::move(sockets[i]);
            sockets.erase(sockets.begin() + i);
        }
    }
}   //  connectTo


TcpSocket::TcpSocket (TcpSocket&& other)
    : m_Handle(other.m_Handle)
{
    other.m_Handle = NO_SOCKET;
}

TcpSocket& TcpSocket::operator= (TcpSocket&& other)
{
    swap(m_Handle, other.m_Handle);
    return *this;
}

TcpSocket::~TcpSocket (void)
{
    if (m_Handle != NO_SOCKET) close_socket(m_Handle);
}

void TcpSocket::send (
        const uint8_t* data,
        const size_t size,
        const Waiting& waiting
)
{
    size_t offset = 0;
    while (offset < size) {
        const auto sent = ::send(m_Handle, (const char*)data + offset, (int)min(size - offset, MAX_CALL_SIZE), SEND_FLAGS);
        if (sent >= 0) {
            offset += (size_t)sent;
            continue;
        }
        if (!is_waiting_needed()) throw Failure(Error::CONNECTION_LOST);
        wait_sockets({ m_Handle }, true, waiting.partMs());
    }
}

size_t TcpSocket::receive (
        uint8_t* buffer,
        const size_t size,
        const Waiting& waiting
)
{
    for (;;) {
        //  Also when the data come without a break: the time of the request is limited
        const int part_ms = waiting.partMs();
        const auto received = ::recv(m_Handle, (char*)buffer, (int)min(size, MAX_CALL_SIZE), 0);
        if (received >= 0) return (size_t)received;
        if (!is_waiting_needed()) throw Failure(Error::CONNECTION_LOST);
        wait_sockets({ m_Handle }, false, part_ms);
    }
}


}   //  end namespace Net

}   //  end namespace UapkiNS
