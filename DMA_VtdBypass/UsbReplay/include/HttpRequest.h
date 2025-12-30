
#pragma once
#include <string>
#include <vector>

#include <Winhttp.h>

using namespace std;
string GetHost(string strUrl);
string GetRequestStr(string strUrl);
string GetHtml(string strUrl, INTERNET_PORT port);
vector<std::string> Split(const std::string& s, const std::string& seperator);