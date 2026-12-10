// Fuzzes the multipart/form-data body parser (TMultipartFormData), which the server runs on a
// client's upload body. Input: first line = the boundary (as taken from the Content-Type header),
// the rest = the body.
#include "fuzz_common.h"
#include <TMultipartFormData>
#include <TfException>

TF_FUZZ_INITIALIZE

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    QByteArray in(reinterpret_cast<const char *>(data), (qsizetype)size);
    qsizetype nl = in.indexOf('\n');
    if (nl < 0) {
        return -1;
    }
    QByteArray boundary = in.left(nl);
    QByteArray body = in.mid(nl + 1);
    try {
        TMultipartFormData form(body, boundary, nullptr);
        (void)form.isEmpty();
        (void)form.formItems();
        const QStringList keys = form.formItems().keys();
        for (const auto &k : keys) {
            (void)form.formItemValue(k);
            (void)form.allFormItemValues(k);
            (void)form.contentType(k.toLatin1());
            (void)form.originalFileName(k.toLatin1());
            (void)form.size(k.toLatin1());
        }
        for (const auto &e : form.entityList(QByteArray("file"))) {
            (void)e.contentType();
            (void)e.originalFileName();
            (void)e.dataName();
        }
    } catch (TfException &) {
        // ClientErrorException / RuntimeException etc.: the framework's documented rejection
    }
    return 0;
}
