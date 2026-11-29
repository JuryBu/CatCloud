package io.github.jurybu.catcloud.ipc;

interface ICatCloudVpnControl {
    String getStatusJson();
    String startVpn(
        String configPath,
        String perAppMode,
        in String[] perAppPackages,
        String activeNodeName,
        String controllerGroupName,
        int activeNodeCount,
        int tunMtu,
        String routeMode
    );
    String reloadVpn(
        String configPath,
        String activeNodeName,
        String controllerGroupName,
        int activeNodeCount,
        int tunMtu,
        String routeMode
    );
    void stopVpn();
    String forceRestartCore();
    void forceGc();
    void setWatchdogPaused(boolean paused);
}
