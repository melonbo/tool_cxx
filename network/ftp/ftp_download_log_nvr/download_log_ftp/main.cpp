#include "ftplib.h"
#include <string>
#include <string.h>
#include <iostream>
#include <vector>
#include <dirent.h>
#include <fstream>
#include <vector>

using namespace std;

char host_ip_addr[] = "172.16.42.1";
char user_name[] = "root";
char user_password[] = "12345";
char path_dst_media[] = "/userdata/";
char path_src_media[] = "/mnt";
char remoteFileListTxt[] = "remoteFileList.txt";
char remoteDirectoryTxt[] = "remoteDirectory.txt";

std::vector<std::string> getFilesInDirectory(const std::string& rootPath)
{
    std::vector<std::string> vector_files;
    std::vector<std::string> vector_directoy;

    vector_directoy.push_back(rootPath);
    DIR* dir;
    struct dirent* entry;

    while(vector_directoy.size())
    {
        std::string directoryPath = vector_directoy.front();
        vector_directoy.erase(vector_directoy.begin());
        if ((dir = opendir(directoryPath.c_str())) != nullptr) {
            while ((entry = readdir(dir)) != nullptr) {
                if (entry->d_type == DT_REG) {  // 判断是否为普通文件
                    vector_files.push_back(rootPath+"/"+entry->d_name);
                    printf("filename %s\n", entry->d_name);
                }else if(entry->d_type == DT_DIR){
                    if(strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")){
                        vector_directoy.push_back(rootPath+"/"+entry->d_name);
                        printf("directory %s\n", entry->d_name);
                    }
                }
            }
            closedir(dir);
        }

    }

    return vector_files;
}

std::vector<std::string> getLineInFile(const std::string& filePath)
{
    std::string line;
    std::vector<std::string> lines;
    std::ifstream file(filePath);

    if (file.is_open()) {
        while (std::getline(file, line)) {
            lines.push_back(line);
        }

        file.close();

        // 打印读取的每一行
        for (const std::string& line : lines) {
            std::cout << line << std::endl;
        }
    } else {
        std::cerr << "Failed to open the file." << std::endl;
    }
    return lines;
}

int main()
{

//    getFilesInDirectory("/mnt/hgfs/share/projects/util/watch_dog");
//    return 0;

    ftplib ftp_client;

    int ret = ftp_client.Connect(host_ip_addr);
    if(ret == 0){
        printf("ftp connect failed\n");
    }

    ret = ftp_client.Login(user_name, user_password);
    if(ret == 0){
        printf("ftp login failed\n");
    }

    ret = ftp_client.Chdir(path_dst_media);
    if(ret == 0){
        printf("ftp change dir failed\n");
    }

    ret = ftp_client.Nlst(remoteFileListTxt, path_dst_media);
    if(ret == 0){
        printf("ftp list file failed\n");
    }
    else{
        printf("ftp list file ok\n");
    }

    ret = ftp_client.Dir(remoteDirectoryTxt, path_dst_media);
    if(ret == 0){
        printf("ftp list dir failed, ret %s\n", ret);
    }
    else{
        printf("ftp list dir ok\n");
    }

    getLineInFile(remoteFileListTxt);
    getLineInFile(remoteDirectoryTxt);


    return 0;
}
