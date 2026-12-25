import importlib.util
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


class GetQQNTConfigURLTest(unittest.TestCase):
    def test_protocol_relative_config_url_uses_https_page_scheme(self):
        index_page = Mock(
            text='var rainbowConfigUrl = "//cdn-go.cn/qq-web/windowsConfig.js";'
        )
        config_page = Mock(text='"ntDownloadX64Url": "https://download.example/QQ.exe"')
        module_path = Path(__file__).resolve().parents[1] / "get_qqnt.py"
        spec = importlib.util.spec_from_file_location("get_qqnt_test", module_path)
        module = importlib.util.module_from_spec(spec)

        with patch("requests.get", side_effect=[index_page, config_page]) as get, \
                patch("os.path.isfile", return_value=True), \
                patch("shutil.copyfile"), \
                patch.object(sys, "argv", ["get_qqnt.py", "Windowsx64"]):
            spec.loader.exec_module(module)

        self.assertEqual(
            get.call_args_list[1].args[0],
            "https://cdn-go.cn/qq-web/windowsConfig.js",
        )


if __name__ == "__main__":
    unittest.main()
