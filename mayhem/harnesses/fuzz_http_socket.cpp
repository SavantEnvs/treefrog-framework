// Fuzzes the server's request READ path: THttpSocket::waitForReadyReadRequest() + read(), the loop
// TActionThread::readRequest() runs on a client connection. It buffers the header (with the 16 KB
// header cap), honours Content-Length, switches large or multipart bodies to a temporary file, then
// builds the THttpRequest. The input is the byte stream the client sends; it is written into one
// end of a socketpair and the THttpSocket reads the other end, as it reads an accepted socket.
#include "fuzz_common.h"
#include "thttpsocket.h"
#include <THttpRequest>
#include <TfException>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>

TF_FUZZ_INITIALIZE

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        return 0;
    }
    fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL) | O_NONBLOCK);
    size_t written = 0;
    auto pump = [&]() {
        // Write what the socket buffer takes; close the write side once everything is sent.
        while (written < size) {
            ssize_t n = ::write(sv[1], data + written, size - written);
            if (n <= 0) {
                break;
            }
            written += (size_t)n;
        }
        if (written >= size && sv[1] >= 0) {
            ::close(sv[1]);
            sv[1] = -1;
        }
    };

    {
        QByteArray readBuffer;
        readBuffer.reserve(4096);  // as TActionThread does (RECV_BUF_SIZE)
        THttpSocket socket(readBuffer, nullptr);
        socket.setSocketDescriptor(sv[0], QAbstractSocket::ConnectedState);
        try {
            for (;;) {
                pump();
                if (socket.waitForReadyReadRequest(10)) {
                    THttpRequest req = socket.read();
                    (void)req.method();
                    (void)req.cookies();
                    (void)req.allParameters();
                    (void)req.multipartFormData().formItems();
                    (void)req.header().toByteArray();
                    break;
                }
                if (socket.state() != QAbstractSocket::ConnectedState) {
                    break;
                }
            }
        } catch (TfException &) {
            // ClientErrorException (e.g. 431 header too large) etc.: the server answers with an error
        }
        socket.abort();
    }
    if (sv[1] >= 0) {
        ::close(sv[1]);
    }
    return 0;
}
