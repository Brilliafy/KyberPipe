# Nautilus Python Extension for KyberPipe
# Allows right-clicking files in GNOME Nautilus to "Send to Phone via KyberPipe"
import subprocess
from urllib.parse import unquote, urlparse
from gi.repository import Nautilus, GObject

class KyberPipeNautilusMenu(GObject.GObject, Nautilus.MenuProvider):
    def __init__(self):
        super().__init__()

    def menu_activate_cb(self, menu, files):
        paths = []
        for file in files:
            uri = file.get_uri()
            parsed = urlparse(uri)
            if parsed.scheme == 'file':
                paths.append(unquote(parsed.path))
        if paths:
            subprocess.Popen(['kyberpipe', 'send-file', '--'] + paths)

    def get_file_items(self, files):
        if not files:
            return []
        
        item = Nautilus.MenuItem(
            name='KyberPipe::SendFiles',
            label='Send to Phone via KyberPipe',
            tip='Transfer selected file(s) to paired phone over encrypted KyberPipe PQC link'
        )
        item.connect('activate', self.menu_activate_cb, files)
        return [item]
