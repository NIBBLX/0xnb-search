#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <vector>

namespace oxnb::search {

struct GeoPoint {
    double lat = 0.0;
    double lon = 0.0;
    bool valid = false;
};

struct GeoPolygon {
    static constexpr size_t MAX_VERTICES = 1024;
    std::vector<GeoPoint> vertices;
    double min_lat = 90.0, max_lat = -90.0;
    double min_lon = 180.0, max_lon = -180.0;

    bool init(std::vector<GeoPoint> pts) {
        if (pts.size() < 3 || pts.size() > MAX_VERTICES) return false;
        min_lat = 90.0; max_lat = -90.0;
        min_lon = 180.0; max_lon = -180.0;
        for (const auto& p : pts) {
            if (!std::isfinite(p.lat) || !std::isfinite(p.lon) ||
                p.lat < -90.0 || p.lat > 90.0 || p.lon < -180.0 || p.lon > 180.0) {
                return false;
            }
            min_lat = std::min(min_lat, p.lat);
            max_lat = std::max(max_lat, p.lat);
            min_lon = std::min(min_lon, p.lon);
            max_lon = std::max(max_lon, p.lon);
        }
        vertices = std::move(pts);
        return true;
    }

    // O(1) AABB reject + O(V) Ray-Casting Point-in-Polygon (<1 us typical)
    bool contains(double lat, double lon) const noexcept {
        if (vertices.size() < 3) return false;
        if (lat < min_lat || lat > max_lat || lon < min_lon || lon > max_lon) return false;

        bool inside = false;
        const size_t n = vertices.size();
        for (size_t i = 0, j = n - 1; i < n; j = i++) {
            double yi = vertices[i].lat, xi = vertices[i].lon;
            double yj = vertices[j].lat, xj = vertices[j].lon;
            bool intersect = ((yi > lat) != (yj > lat)) &&
                             (lon < (xj - xi) * (lat - yi) / ((yj - yi) + 1e-15) + xi);
            if (intersect) inside = !inside;
        }
        return inside;
    }
};

// Haversine distance in kilometers
inline double haversine_km(double lat1, double lon1, double lat2, double lon2) noexcept {
    constexpr double kEarthRadiusKm = 6371.0088;
    constexpr double kDegToRad = 3.14159265358979323846 / 180.0;
    double dlat = (lat2 - lat1) * kDegToRad;
    double dlon = (lon2 - lon1) * kDegToRad;
    double rlat1 = lat1 * kDegToRad;
    double rlat2 = lat2 * kDegToRad;
    double s1 = std::sin(dlat * 0.5);
    double s2 = std::sin(dlon * 0.5);
    double a = s1 * s1 + std::cos(rlat1) * std::cos(rlat2) * s2 * s2;
    double c = 2.0 * std::atan2(std::sqrt(a), std::sqrt(std::max(0.0, 1.0 - a)));
    return kEarthRadiusKm * c;
}

}  // namespace oxnb::search
