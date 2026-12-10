// Fuzzes the WebSocket frame parser (TAbstractWebSocket::parse), the state machine the server
// runs on every byte a WebSocket client sends after the handshake. parse() is protected; this
// subclass reaches it the way the framework's own socket classes (TWebSocket, TEpollWebSocket) do.
// Frames are validated inside parse(). The input is fed in two chunks (split at the first byte's value) to exercise frame continuation.
#include "fuzz_common.h"
#include <THttpRequestHeader>
#include <TfException>
#include <QObject>
#include "tabstractwebsocket.h"
#include "twebsocketframe.h"

TF_FUZZ_INITIALIZE

namespace {
class FuzzWebSocket : public TAbstractWebSocket {
public:
    FuzzWebSocket() : TAbstractWebSocket(THttpRequestHeader()) { }
    ~FuzzWebSocket() { closing = true; }
    int feed(QByteArray &d) { return parse(d); }
    void disconnect() override { }
    qintptr socketDescriptor() const override { return -1; }
    QList<TWebSocketFrame> frames;

protected:
    QObject *thisObject() override { return &obj; }
    int64_t writeRawData(const QByteArray &data) override { return data.size(); }
    QList<TWebSocketFrame> &websocketFrames() override { return frames; }

private:
    QObject obj;
};
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0) {
        return -1;
    }
    QByteArray in(reinterpret_cast<const char *>(data), (qsizetype)size);
    qsizetype split = (qsizetype)(data[0]) % (in.size() + 1);
    try {
        FuzzWebSocket ws;
        QByteArray a = in.left(split);
        QByteArray b = in.mid(split);
        if (ws.feed(a) >= 0) {
            ws.feed(b);
        }
        for (const auto &f : std::as_const(ws.frames)) {
            (void)f.isValid();
            (void)f.isControlFrame();
            (void)f.opCode();
            (void)f.payload().size();
            (void)f.toByteArray();
        }
    } catch (TfException &) {
        // ClientErrorException / RuntimeException etc.: the framework's documented rejection
    }
    return 0;
}
