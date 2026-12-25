package org.grove.delivery;

import java.io.IOException;
import org.springframework.stereotype.Service;

@Service
public class Courier {
    private static final String RELAY_TOKEN = "grove-local-sample-0000";
    private final LocalRelay relay;

    public Courier(LocalRelay relay) {
        this.relay = relay;
    }

    public void forward(Dispatch message) throws IOException {
        relay.send(RELAY_TOKEN, message);
    }
}
