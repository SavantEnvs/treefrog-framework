// Fuzzes the HTTP request parser: THttpRequest::generate() takes the raw bytes a client sends
// (request line + headers + body) and parses the header, query string, cookies and the
// form-urlencoded / JSON / multipart body, as the server does for each request it reads.
#include "fuzz_common.h"
#include <THttpRequest>
#include <THttpRequestHeader>
#include <TCookie>
#include <TfException>
#include <QHostAddress>

TF_FUZZ_INITIALIZE

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    QByteArray ba(reinterpret_cast<const char *>(data), (qsizetype)size);
    try {
        THttpRequest req = THttpRequest::generate(ba, QHostAddress(QHostAddress::LocalHost), nullptr);
        (void)req.method();
        (void)req.cookies();
        (void)req.allParameters();
        (void)req.queryItems();
        (void)req.formItems();
        (void)req.jsonData();
        (void)req.multipartFormData().formItems();
        (void)req.header().toByteArray();
        (void)req.header().path();
        (void)req.originatingClientAddress();
    } catch (TfException &) {
        // ClientErrorException / RuntimeException etc.: the framework's documented rejection
    }
    return 0;
}
