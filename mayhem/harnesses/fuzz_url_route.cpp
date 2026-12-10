// Fuzzes the routes.cfg parser and request-path router (TUrlRoute): each input line but the last
// is a route definition ("match /blog/:param 'blog#show'"), added with addRouteFromString() as
// parseConfigFile() does; the last line is "<METHOD> <path>", routed with findRouting() as the
// server does for every request. addRouteFromString() is protected; a subclass reaches it, as
// upstream's own src/test/urlrouter test does. Each input builds a fresh route table.
#include "fuzz_common.h"
#include <TfException>
#include <TUrlRoute>

TF_FUZZ_INITIALIZE

namespace {
class FuzzUrlRoute : public TUrlRoute {
public:
    using TUrlRoute::addRouteFromString;
};
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    QByteArray in(reinterpret_cast<const char *>(data), (qsizetype)size);
    QStringList lines = QString::fromUtf8(in).split(QLatin1Char('\n'));
    QString request = lines.takeLast();
    try {
        FuzzUrlRoute route;
        for (const QString &l : lines) {
            route.addRouteFromString(l);
        }
        static const Tf::HttpMethod methods[] = {Tf::Get, Tf::Post, Tf::Put, Tf::Delete, Tf::Patch};
        Tf::HttpMethod m = methods[(size ? data[0] : 0) % 5];
        QString path = request.section(QLatin1Char(' '), 1);
        TRouting r = route.findRouting(m, TUrlRoute::splitPath(path));
        (void)r.controller;
        (void)route.findUrl(QStringLiteral("blog"), QStringLiteral("show"), QStringList{QStringLiteral("1")});
        (void)route.allRoutes().size();
    } catch (TfException &) {
    }
    return 0;
}
