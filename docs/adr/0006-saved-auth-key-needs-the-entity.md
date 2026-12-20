# A saved auth key is used only when the build can take one

A tailnet auth key left in the device's storage by earlier firmware used to join the tailnet even when the YAML had no `auth_key`, so a board flashed for Tailcat alone joined a tailnet nobody asked for. A saved auth key is now used only when the build includes the auth key entity, the one way to enter it at run time. Otherwise it is ignored and a warning names it.
