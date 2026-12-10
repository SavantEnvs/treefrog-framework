// Fuzzes the session-cookie decoder: with Session.StoreType=cookie the client sends the session
// back as an lz4 block (Tf::lz4Uncompress, TreeFrog's own block framing over lz4) holding a
// QDataStream-serialized QVariantMap. TSessionCookieStore::find() checks an HMAC first, so the
// harness calls the same decode steps it runs after that check. Also round-trips lz4Compress.
#include "fuzz_common.h"
#include <TGlobal>
#include <QDataStream>
#include <QVariantMap>
#include <cstdlib>

TF_FUZZ_INITIALIZE

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    QByteArray in(reinterpret_cast<const char *>(data), (qsizetype)size);
    QByteArray out = Tf::lz4Uncompress(in);
    if (!out.isEmpty()) {
        QDataStream ds(&out, QIODevice::ReadOnly);
        ds.setVersion(QDataStream::Qt_5_15);
        QVariantMap m;
        ds >> m;
        (void)m.keys();
    }
    QByteArray comp = Tf::lz4Compress(in);
    QByteArray back = Tf::lz4Uncompress(comp);
    if (back != in) {
        abort();  // lz4Compress/lz4Uncompress must round-trip
    }
    return 0;
}
