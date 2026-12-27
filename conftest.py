# Đảm bảo import được các package shield/, logger/, checker/ khi chạy pytest từ thư mục gốc.
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
