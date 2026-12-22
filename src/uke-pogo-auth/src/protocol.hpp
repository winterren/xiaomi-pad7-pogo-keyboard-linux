// SPDX-License-Identifier: MIT
#pragma once
// Original implementation of the bounded kernel handoff and object ABI.
// Wire facts: pinned QCOMTEE/MINK interfaces and the documented WN8030 exchange.
#include "../../uke-cdsp-pogo-firmware/src/auth-image.hpp"
#include "rpmb_listener.hpp"
#include <MinkCom.h>
#include <memory>
#include <openssl/crypto.h>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <iostream>
#include <optional>
#include <span>
#include <string_view>
namespace uke_pogo_auth {
template<size_t N> struct Secret {
    std::array<unsigned char,N> bytes{};
    ~Secret(){OPENSSL_cleanse(bytes.data(),bytes.size());}
};
struct Request {
    uint32_t epoch=0;
    Secret<16> uid,challenge,host;
    bool operator==(const Request &other)const {
        return epoch==other.epoch&&uid.bytes==other.uid.bytes&&challenge.bytes==other.challenge.bytes&&host.bytes==other.host.bytes;
    }
};
static inline unsigned nibble(char c) {
    if(c>='0'&&c<='9')return c-'0';
    if(c>='a'&&c<='f')return c-'a'+10;
    if(c>='A'&&c<='F')return c-'A'+10;
    throw std::runtime_error("Invalid kernel authentication encoding");
}
static inline void decode(std::string_view text,Secret<16> &out) {
    need(text.size()==32,"Invalid kernel authentication field length");
    for(size_t i=0;i<16;i++)out.bytes[i]=nibble(text[2*i])*16+nibble(text[2*i+1]);
}
static inline Request parse(std::string_view text) {
    need(!text.empty()&&text.size()<=160,"Invalid kernel authentication request size");
    const auto whitespace=[](char c){return c==' '||c=='\t'||c=='\n';};
    std::array<std::string_view,5> fields{};size_t p=0;
    for(auto &field:fields) {
        while(p<text.size()&&whitespace(text[p]))p++;
        const auto begin=p;while(p<text.size()&&!whitespace(text[p]))p++;
        need(p>begin,"Incomplete kernel authentication request");field=text.substr(begin,p-begin);
    }
    while(p<text.size()&&whitespace(text[p]))p++;
    need(p==text.size()&&fields[0]=="1","Unknown kernel authentication ABI or trailing data");
    Request out;const auto result=std::from_chars(fields[1].data(),fields[1].data()+fields[1].size(),out.epoch);
    need(result.ec==std::errc{}&&result.ptr==fields[1].data()+fields[1].size(),"Invalid kernel authentication epoch");
    decode(fields[2],out.uid);decode(fields[3],out.challenge);decode(fields[4],out.host);return out;
}
static constexpr size_t UkeBlock=0x1040,UkePayload=4096;
static inline void put32(uint8_t *b,size_t at,uint32_t value) {
    for(unsigned i=0;i<4;i++)b[at+i]=uint8_t(value>>(8*i));
}
static inline uint32_t get32(const uint8_t *b,size_t at) {
    return uint32_t(b[at])|uint32_t(b[at+1])<<8|uint32_t(b[at+2])<<16|uint32_t(b[at+3])<<24;
}
// Uke devauth TA wire block (recovered from stock OS4.0.4.0 libmidevauth.so):
// [0]=1, [4]=command, [8]=4096, payload at [12]:
// UID hex (32), key-meta hex (8), raw challenge (16), zero fill.
static inline Secret<UkeBlock> command(const Request &request) {
    Secret<UkeBlock> out{};
    uint8_t *b=out.bytes.data();
    put32(b,0,1);put32(b,4,0x2020);put32(b,8,UkePayload);
    constexpr char digits[]="0123456789abcdef";
    uint8_t *p=b+12;
    for(size_t i=0;i<16;i++){p[2*i]=digits[request.uid.bytes[i]>>4];p[2*i+1]=digits[request.uid.bytes[i]&15];}
    constexpr char key_metadata[]="00000002";
    std::copy_n(key_metadata,8,p+32);
    std::copy(request.challenge.bytes.begin(),request.challenge.bytes.end(),p+40);
    return out;
}
class ObjectRef {
    Object object_=Object_NULL;
public:
    ObjectRef()=default;
    ~ObjectRef(){if(!Object_isNull(object_))(void)Object_release(object_);}
    ObjectRef(const ObjectRef&)=delete;ObjectRef& operator=(const ObjectRef&)=delete;
    Object get()const{return object_;}
    Object *output(){return &object_;}
    void adopt(Object object){need(Object_isNull(object_),"Authentication object already owned");object_=object;}
    void require()const{need(!Object_isNull(object_),"TEE returned no authentication object");}
};
class TeeTransport {
    // Destruction releases the app before loader/client/root and callback workers.
    ObjectRef root_,client_,loader_,app_;
    std::unique_ptr<RpmbListener> rpmb_;
public:
    explicit TeeTransport(std::span<const unsigned char> admitted_image) {
        need(admitted_image.size()==uke_local_fw::auth_bytes,"Wrong authentication image size");
        const int root_status=MinkCom_getRootEnvObject(root_.output());
        need(root_status==0,"Cannot obtain the QTEE root environment");root_.require();
        const int client_status=MinkCom_getClientEnvObject(root_.get(),client_.output());
        need(client_status==0,"Cannot register the QTEE authentication client");client_.require();
        uint32_t loader_uid=122;ObjectArg open[2]{};
        open[0].bi={&loader_uid,sizeof(loader_uid)};open[1].o=Object_NULL;
        const int open_status=Object_invoke(client_.get(),0,open,ObjectCounts_pack(1,0,0,1));
        loader_.adopt(open[1].o);need(open_status==0,"Cannot obtain the QSEE-compatible app loader");loader_.require();
        constexpr char filename[]="devauth";Secret<128> distribution;
        ObjectArg load[4]{};load[0].bi={admitted_image.data(),admitted_image.size()};
        load[1].bi={filename,sizeof(filename)};load[2].b={distribution.bytes.data(),distribution.bytes.size()};load[3].o=Object_NULL;
        const int load_status=Object_invoke(loader_.get(),1,load,ObjectCounts_pack(2,1,0,1));
        app_.adopt(load[3].o);
        need(load_status==0&&load[2].b.size<=distribution.bytes.size(),"QTEE refused the exact Uke authentication image");app_.require();
        rpmb_=std::make_unique<RpmbListener>();
        need(rpmb_->register_service(root_.get(),client_.get()),"Cannot register the QTEE RPMB listener");
    }
    Secret<16> issue(const Request &request) {
        std::fprintf(stderr,"[req] epoch=%u\n",request.epoch);
        auto input=command(request);
        Secret<UkeBlock> response{};
        response.bytes.fill(0xff);
        put32(response.bytes.data(),4,uint32_t(UkePayload));
        uint32_t is64=1;ObjectArg args[10]{};
        args[0].bi={input.bytes.data(),input.bytes.size()};
        args[1].bi={response.bytes.data(),response.bytes.size()};
        args[2].bi={nullptr,0};args[3].bi={&is64,sizeof(is64)};
        args[4].b={input.bytes.data(),input.bytes.size()};
        args[5].b={response.bytes.data(),response.bytes.size()};
        for(size_t i=6;i<10;i++)args[i].o=Object_NULL;
        const int status=Object_invoke(app_.get(),0,args,ObjectCounts_pack(4,2,4,0));
        need(status==0,"Authentication TEE call failed; no token was submitted");
        need(args[4].b.ptr==input.bytes.data()&&args[5].b.ptr==response.bytes.data()&&
             args[4].b.size<=UkeBlock&&args[5].b.size>=8&&args[5].b.size<=UkeBlock,
             "Truncated, replaced or oversized authentication reply");
        const uint8_t *r=response.bytes.data();
        const uint32_t result=get32(r,0),length=get32(r,4);
        std::fprintf(stderr,"[ta] invoke=%d in_size=%zu out_size=%zu status=0x%08x len=%u\n",
                     status,(size_t)args[4].b.size,(size_t)args[5].b.size,result,length);
        // 0xaa00000d is the stock "no filesystem listener" status; the TA
        // still returns a valid host token in response[8:8+length].
        need(result==0||result==0xaa00000du,"Authentication TA returned an error; no token was submitted");
        need(length==16,"Authentication TA returned an unexpected token length");
        Secret<16> token;std::copy_n(r+8,16,token.bytes.begin());
        need(std::any_of(token.bytes.begin(),token.bytes.end(),[](auto b){return b!=0;})&&
             std::any_of(token.bytes.begin(),token.bytes.end(),[](auto b){return b!=0xff;}),
             "Authentication TA returned no usable token");
        return token;
    }
    // Diagnostic raw TA command using the Uke 0x1040 block format.
    void raw(uint32_t id,const uint8_t *payload4096,uint32_t &out_status,uint32_t &out_len,uint8_t *out,size_t &out_size) {
        Secret<UkeBlock> input{};
        uint8_t *b=input.bytes.data();
        put32(b,0,1);put32(b,4,id);put32(b,8,UkePayload);
        if(payload4096)std::copy_n(payload4096,UkePayload,b+12);
        Secret<UkeBlock> response{};
        response.bytes.fill(0xff);
        put32(response.bytes.data(),4,uint32_t(UkePayload));
        uint32_t is64=1;ObjectArg args[10]{};
        args[0].bi={input.bytes.data(),input.bytes.size()};
        args[1].bi={response.bytes.data(),response.bytes.size()};
        args[2].bi={nullptr,0};args[3].bi={&is64,sizeof(is64)};
        args[4].b={input.bytes.data(),input.bytes.size()};
        args[5].b={response.bytes.data(),response.bytes.size()};
        for(size_t i=6;i<10;i++)args[i].o=Object_NULL;
        const int status=Object_invoke(app_.get(),0,args,ObjectCounts_pack(4,2,4,0));
        need(status==0,"Authentication TEE call failed; no token was submitted");
        const uint8_t *r=response.bytes.data();
        out_status=get32(r,0);out_len=get32(r,4);
        out_size=out_len<=UkePayload?out_len:0;
        if(out&&out_size)std::copy_n(r+8,out_size,out);
    }
};
template<class Backend,class Bridge,class Clock>
bool process(const Request &request,Backend &backend,Bridge &bridge,Clock now) {
    const auto start=now();auto token=backend.issue(request);
    if(now()-start>=std::chrono::seconds(4))return false;
    const auto current=bridge.current();
    if(!current||!(*current==request)||now()-start>=std::chrono::seconds(4))return false;
    return bridge.submit(request.epoch,token);
}
} // namespace uke_pogo_auth
