#!/bin/bash
# build_and_package.sh

# 设置变量
APP_NAME="ONVIFClient"
VERSION="1.0.0"
BUILD_DIR="build"
DIST_DIR="dist"
PACKAGE_DIR="${APP_NAME}-${VERSION}"

# 清理之前的构建
echo "清理构建目录..."
rm -rf ${BUILD_DIR} ${DIST_DIR} ${PACKAGE_DIR}

# 创建构建目录
mkdir -p ${BUILD_DIR}
cd ${BUILD_DIR}

# 配置CMake
echo "配置CMake..."
cmake .. -DCMAKE_BUILD_TYPE=Release

# 编译
echo "开始编译..."
make -j$(nproc)

# 返回项目根目录
cd ..

# 创建分发目录结构
echo "创建分发目录..."
mkdir -p ${PACKAGE_DIR}/{bin,lib,plugins,config,resources,translations,doc}

# 复制可执行文件
echo "复制可执行文件..."
cp ${BUILD_DIR}/onvif_client ${PACKAGE_DIR}/bin/

# 复制Qt库
echo "复制Qt库..."
QT_PATH=$(qmake -query QT_INSTALL_PREFIX)
cp -r ${QT_PATH}/lib/*.so* ${PACKAGE_DIR}/lib/ 2>/dev/null || true

# 复制gSOAP库
echo "复制gSOAP库..."
find /usr/lib -name "libgsoap*.so*" -exec cp {} ${PACKAGE_DIR}/lib/ \; 2>/dev/null || true
find /usr/local/lib -name "libgsoap*.so*" -exec cp {} ${PACKAGE_DIR}/lib/ \; 2>/dev/null || true

# 复制FFmpeg库
echo "复制FFmpeg库..."
find /usr/lib -name "libav*.so*" -exec cp {} ${PACKAGE_DIR}/lib/ \; 2>/dev/null || true
find /usr/local/lib -name "libav*.so*" -exec cp {} ${PACKAGE_DIR}/lib/ \; 2>/dev/null || true

# 复制资源文件
echo "复制资源文件..."
cp -r resources/* ${PACKAGE_DIR}/resources/
cp config/sample_config.ini ${PACKAGE_DIR}/config/onvif_client.ini
cp README.md ${PACKAGE_DIR}/doc/
cp LICENSE ${PACKAGE_DIR}/doc/

# 创建启动脚本
echo "创建启动脚本..."
cat > ${PACKAGE_DIR}/run.sh << 'EOF'
#!/bin/bash
# ONVIF客户端启动脚本

# 设置库路径
export LD_LIBRARY_PATH=$(dirname "$0")/lib:$LD_LIBRARY_PATH
export QT_PLUGIN_PATH=$(dirname "$0")/plugins:$QT_PLUGIN_PATH

# 启动程序
cd $(dirname "$0")
./bin/onvif_client
EOF

chmod +x ${PACKAGE_DIR}/run.sh

# 创建桌面文件
echo "创建桌面文件..."
cat > ${PACKAGE_DIR}/${APP_NAME}.desktop << EOF
[Desktop Entry]
Name=ONVIF视频监控客户端
Comment=基于ONVIF协议的视频监控客户端
Exec=${PACKAGE_DIR}/run.sh
Icon=${PACKAGE_DIR}/resources/icons/app.png
Terminal=false
Type=Application
Categories=AudioVideo;Video;
StartupNotify=true
EOF

# 打包
echo "打包..."
tar -czf ${DIST_DIR}/${APP_NAME}-${VERSION}-linux-x64.tar.gz ${PACKAGE_DIR}

echo "构建完成！"
echo "打包文件: ${DIST_DIR}/${APP_NAME}-${VERSION}-linux-x64.tar.gz"