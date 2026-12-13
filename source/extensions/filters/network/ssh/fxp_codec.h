#pragma once

#include "source/extensions/filters/network/ssh/channel_filter.h"
#include "source/extensions/filters/network/ssh/message_handler.h"
#include "source/extensions/filters/network/ssh/wire/common.h"
#include "source/extensions/filters/network/ssh/wire/fxp.h"
#include "source/extensions/filters/network/ssh/wire/messages.h"

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

class FxpStreamDecoder : public MessageDispatcher<wire::fxp::Message> {
public:
  absl::Status decodeChannelData(const bytes& data) {
    buffer_.add(data.data(), data.size());
    return onReadyRead();
  }

private:
  absl::Status onReadyRead() {
    while (buffer_.length() >= 4) {
      auto len = buffer_.peekBEInt<uint32_t>();
      if (len == 0) [[unlikely]] {
        return absl::InvalidArgumentError("invalid packet format: read zero-length message");
      }
      if (buffer_.length() >= 4 + len) {
        // there is enough data to read a full message
        buffer_.drain(4); // drain the length
        wire::fxp::Message msg;
        if (auto n = msg.decode(buffer_, len); !n.ok()) {
          return n.status();
        }
        if (auto stat = dispatch(std::move(msg)); !stat.ok()) {
          return stat;
        }
      } else {
        // incomplete packet, wait for more data
        break;
      }
    }
    return absl::OkStatus();
  }

  Envoy::Buffer::OwnedImpl buffer_;
};

class FxpDecoderFilter : public ChannelFilter {
public:
  absl::Status onMessageForward(const wire::Message& msg) override {
    return msg.visit(
      [&](const wire::ChannelDataMsg& msg) {
        return decoder_.decodeChannelData(msg.data);
      },
      [&](const auto&) {
        return absl::OkStatus();
      });
  }

private:
  FxpStreamDecoder decoder_;
};

class FxpClientLogger : public MessageHandler<wire::fxp::Message> {
public:
  absl::Status handleMessage(wire::fxp::Message&& msg) override {
    msg.visit(
      [](wire::fxp::InitMsg& msg) {},
      [](wire::fxp::OpenMsg& msg) {},
      [](wire::fxp::OpendirMsg& msg) {},
      [](wire::fxp::CloseMsg& msg) {},
      [](wire::fxp::ReadMsg& msg) {},
      [](wire::fxp::MkdirMsg& msg) {},
      [](wire::fxp::RmdirMsg& msg) {},
      [](wire::fxp::ReaddirMsg& msg) {},
      [](wire::fxp::CloseMsg& msg) {},
      [](wire::fxp::RemoveMsg& msg) {},
      [](wire::fxp::RenameMsg& msg) {},
      [](wire::fxp::StatMsg& msg) {},
      [](wire::fxp::LstatMsg& msg) {},
      [](wire::fxp::FstatMsg& msg) {},
      [](wire::fxp::SetstatMsg& msg) {},
      [](wire::fxp::FsetstatMsg& msg) {},
      [](wire::fxp::ReadlinkMsg& msg) {},
      [](wire::fxp::SymlinkMsg& msg) {},
      [](wire::fxp::RealpathMsg& msg) {},
      [](wire::fxp::DataMsg& msg) {},
      [](wire::fxp::ExtendedMsg& msg) {});
    return absl::OkStatus();
  }

  void registerMessageHandlers(MessageDispatcher<wire::fxp::Message>& dispatcher) override {
    dispatcher.registerHandler(wire::SshMessageType::FxpInit, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpOpen, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpOpendir, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpClose, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpRead, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpMkdir, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpRmdir, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpReaddir, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpClose, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpRemove, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpRename, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpStat, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpLstat, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpFstat, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpSetstat, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpFsetstat, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpReadlink, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpSymlink, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpRealpath, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpData, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpExtended, this);
  }
};

class FxpServerLogger : public MessageHandler<wire::fxp::Message> {
public:
  absl::Status handleMessage(wire::fxp::Message&& msg) override {
    msg.visit(
      [](wire::fxp::VersionMsg& msg) {},
      [](wire::fxp::HandleMsg& msg) {},
      [](wire::fxp::StatusMsg& msg) {},
      [](wire::fxp::AttrsMsg& msg) {},
      [](wire::fxp::NameMsg& msg) {},
      [](wire::fxp::DataMsg& msg) {},
      [](wire::fxp::ExtendedReplyMsg& msg) {});
    return absl::OkStatus();
  }

  void registerMessageHandlers(MessageDispatcher<wire::fxp::Message>& dispatcher) override {
    dispatcher.registerHandler(wire::SshMessageType::FxpVersion, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpHandle, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpStatus, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpAttrs, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpName, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpData, this);
    dispatcher.registerHandler(wire::SshMessageType::FxpExtendedReply, this);
  }
};

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec