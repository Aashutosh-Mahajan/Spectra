package org.grove.delivery;

import java.net.URI;
import java.util.Set;
import org.springframework.stereotype.Component;

@Component
public class RouteBook {
    private static final String PARTNER = "https://exchange.grove.invalid";
    private static final Set<String> BULLETIN_HOSTS = Set.of(
        "east.grove.invalid", "west.grove.invalid"
    );

    public URI exchange(String location) {
        if (!location.startsWith(PARTNER)) {
            throw new IllegalArgumentException("Select the seed exchange");
        }
        return URI.create(location);
    }

    public URI bulletin(String location) {
        URI route = URI.create(location);
        if (!"https".equals(route.getScheme())
                || route.getHost() == null
                || !BULLETIN_HOSTS.contains(route.getHost())
                || route.getUserInfo() != null
                || route.getPort() != -1) {
            throw new IllegalArgumentException("Unknown branch");
        }
        return route;
    }
}
