import { expect } from "chai";
import kestrel from "kestrel";
import "mocha";

declare function gc(): void;

describe("DeviceManager", function () {
    afterEach(gc);

    it("should enumerate devices", async () => {
        const deviceManager = kestrel.getDeviceManager();
        const devices = await deviceManager.enumerateDevices();
        expect(devices.length).to.be.above(0);
    });
});
