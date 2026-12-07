## enip-analyzer.pac
##
## Binpac Ethernet/IP (ENIP) Analyzer - Adds processing functions to ENIP_Flow to generate events.
##
## Author:  Stephen Kleinheider
## Contact: stephen.kleinheider@inl.gov
##
## Copyright (c) 2023 Battelle Energy Alliance, LLC.  All rights reserved.

%extern{
    #include <map>
    #include <sstream>
    #include <random>
    #include <tuple>
    #include <vector>
%}
%header{

    typedef struct CIP_Request_Path {
        uint32 class_id, instance_id, attribute_id;

        CIP_Request_Path(){
            class_id = UINT32_MAX;
            instance_id = UINT32_MAX;
            attribute_id = UINT32_MAX;
        }

    }CIP_Request_Path;


    uint32 get_unsigned(const_bytestring data);
    uint32 get_number(uint8 size, uint32 x, const_bytestring data);
    CIP_Request_Path parse_request_path_range(const_bytestring data, uint32 start, uint32 end);
    CIP_Request_Path parse_request_path(const_bytestring data);
    CIP_Request_Path parse_request_multiple_service_packet(const_bytestring data, uint32 starting_location,
                                                           uint32 service_end);
    bool get_service_packet_location(uint16 service_offset, uint16 service_count,
                                     uint32 services_length, uint32 required_length,
                                     uint32* location);
%}

%code{

    // Get uint32 number from status_extended array
    uint32 get_unsigned(const_bytestring data)
    {
        if(data.length() == 0)
        {
            return UINT32_MAX;
        }
        uint32 number = 0;
        for ( int32 i = 0; i < data.length(); ++i ){
            number <<= 8;
            number |= data[i];

            if ( i == 3 )
                return number;
        }
        return number;
    }

    // Get uint32 number from data in request path
    uint32 get_number(uint8 size, uint32 x, const_bytestring data)
    {
        uint32 need = (size == 0) ? 1 : (size == 1) ? 2 : 4;
        uint32 data_length = data.length();
        if ( size > 2 || x > data_length || need > data_length - x )
            return UINT32_MAX;
        if(size == 0)
            return data[x];
        else if (size == 1)
            return (data[x+1] << 8) | data[x];
        else if (size == 2)
            return (data[x+3] << 24) | (data[x+2] << 13) | (data[x+1] << 8) | data[x];

        return UINT32_MAX;
    }

    // Parse a request path within the bounded [start, end) range.
    CIP_Request_Path parse_request_path_range(const_bytestring data, uint32 start, uint32 end)
    {
        CIP_Request_Path request_path;

        uint32 data_length = data.length();
        if ( start > end || end > data_length )
            return request_path;

        uint32 x = start;

        while ( x < end )
        {
            uint32 remaining = end - x;
            if ( remaining < 2 || (data[x] >> 5) != 1 )
                return request_path;

            uint16 choice = (data[x] & 0x1c) >> 2;
            uint16 size = data[x] & 3;
            if ( size > 2 )
                return request_path;

            uint32 segment_header = (size > 0) ? 2 : 1;
            uint32 segment_body = (size == 0) ? 1 : (size == 1) ? 2 : 4;
            if ( segment_header + segment_body > remaining )
                return request_path;

            x += segment_header;
            uint32 number = get_number(size, x, data);

            if(choice == 0)
                request_path.class_id = number;
            else if(choice == 1)
                request_path.instance_id = number;
            else if(choice == 4)
                request_path.attribute_id = number;

            x += segment_body;
        }

        return request_path;
    }

    // Parse request path and return CIP_Request_Path struct
    CIP_Request_Path parse_request_path(const_bytestring data)
    {
        return parse_request_path_range(data, 0, data.length());
    }

    // Parse request path from multiple service packet and return CIP_Request_Path struct
    CIP_Request_Path parse_request_multiple_service_packet(const_bytestring data, uint32 starting_location,
                                                           uint32 service_end)
    {
        CIP_Request_Path request_path;
        uint32 data_length = data.length();

        // The nested request-path length byte must be present in this service.
        if ( service_end > data_length || starting_location >= service_end )
            return request_path;

        uint32 path_start = starting_location + 1;
        uint32 path_length = (uint32)data[starting_location] * 2;
        if ( path_length > service_end - path_start )
            return request_path;

        return parse_request_path_range(data, path_start, path_start + path_length);
    }

    // Translate a Multiple Service Packet offset into the services bytestring.
    bool get_service_packet_location(uint16 service_offset, uint16 service_count,
                                     uint32 services_length, uint32 required_length,
                                     uint32* location)
    {
        uint32 service_table_length = 2 + ((uint32)service_count * 2);
        if ( (uint32)service_offset < service_table_length )
            return false;

        uint32 candidate = (uint32)service_offset - service_table_length;
        if ( candidate > services_length || required_length > services_length - candidate )
            return false;

        *location = candidate;
        return true;
    }

%}

refine flow ENIP_Flow += {

    ###############################################################################################
    ############################  Process data for enip_header event  #############################
    ###############################################################################################
    function process_enip_header(enip_header: ENIP_Header): bool
        %{
            if ( ::enip_header )
            {
                zeek::BifEvent::enqueue_enip_header(connection()->zeek_analyzer(),
                                                    connection()->zeek_analyzer()->Conn(),
                                                    ${enip_header.is_originator},
                                                    zeek::make_intrusive<zeek::StringVal>(${enip_header.packet_correlation_id}),
                                                    ${enip_header.command},
                                                    ${enip_header.length},
                                                    ${enip_header.session_handle},
                                                    ${enip_header.status},
                                                    to_stringval(${enip_header.sender_context}),
                                                    ${enip_header.options});
            }
            return true;
        %}

    ###############################################################################################
    #############################  Process data for cip_header event  #############################
    ###############################################################################################
    function process_cip_header(cip_header: CIP_Header): bool
        %{
            if ( ::cip_header )
            {
                // MULTIPLE_SERVICE CIP header data is parsed in process_multiple_service_request 
                // and process_multiple_service_response functions, so no need to duplicate
                // parsing here
                if(${cip_header.service_code} == MULTIPLE_SERVICE)
                    return true;

                uint32 status = UINT32_MAX;
                uint32 status_extended = UINT32_MAX;
                CIP_Request_Path request_path;

                if(${cip_header.request_or_response} == 1)
                {
                    status = ${cip_header.response_packet.status};
                    status_extended = get_unsigned(${cip_header.response_packet.status_extended});
                }else
                {
                    request_path = parse_request_path(${cip_header.request_path.request_path});
                }

                zeek::BifEvent::enqueue_cip_header(connection()->zeek_analyzer(),
                                                   connection()->zeek_analyzer()->Conn(),
                                                   ${cip_header.is_originator},
                                                   zeek::make_intrusive<zeek::StringVal>(${cip_header.packet_correlation_id}),
                                                   ${cip_header.cip_sequence_count},
                                                   ${cip_header.service_code},
                                                   (${cip_header.request_or_response} == 1),
                                                   status,
                                                   status_extended,
                                                   request_path.class_id,
                                                   request_path.instance_id,
                                                   request_path.attribute_id,
                                                   1);
            }
            return true;
        %}

    ###############################################################################################
    ###############################  Process data for cip_io event  ###############################
    ###############################################################################################
    function process_cip_io(cip_io_item: CIP_IO): bool
        %{
            if ( ::cip_io )
            {
                zeek::BifEvent::enqueue_cip_io(connection()->zeek_analyzer(),
                                               connection()->zeek_analyzer()->Conn(),
                                               ${cip_io_item.is_originator},
                                               zeek::make_intrusive<zeek::StringVal>(${cip_io_item.packet_correlation_id}),
                                               ${cip_io_item.sequenced_address_item.connection_identifier},
                                               ${cip_io_item.sequenced_address_item.encap_sequence_number},
                                               ${cip_io_item.connected_data_length},
                                               to_stringval(${cip_io_item.connected_data_item}));
            }
            return true;
        %}

    ###############################################################################################
    ############################  Process data for cip_identity event  ############################
    ###############################################################################################
    function process_cip_identity_item(identity_item: CIP_Identity_Item): bool
        %{
            if ( ::cip_identity )
            {
                zeek::BifEvent::enqueue_cip_identity(connection()->zeek_analyzer(),
                                                     connection()->zeek_analyzer()->Conn(),
                                                     ${identity_item.is_originator},
                                                     zeek::make_intrusive<zeek::StringVal>(${identity_item.packet_correlation_id}),
                                                     ${identity_item.encapsulation_version},
                                                     ${identity_item.socket_address.sin_addr},
                                                     ${identity_item.socket_address.sin_port},
                                                     ${identity_item.vendor_id},
                                                     ${identity_item.device_type},
                                                     ${identity_item.product_code},
                                                     ${identity_item.revision_major},
                                                     ${identity_item.revision_minor},
                                                     ${identity_item.status},
                                                     ${identity_item.serial_number},
                                                     to_stringval(${identity_item.product_name}),
                                                     ${identity_item.state});
            }
            return true;
        %}

    ###############################################################################################
    ##########################  Process data for register_session event  ##########################
    ###############################################################################################
    function process_register_session(message: Register_Session): bool
        %{
            if ( ::register_session )
            {
                zeek::BifEvent::enqueue_register_session(connection()->zeek_analyzer(),
                                                         connection()->zeek_analyzer()->Conn(),
                                                         ${message.is_originator},
                                                         ${message.protocol_version},
                                                         ${message.options_flags});
            }
            return true;
        %}

    ###############################################################################################
    ############################  Process data for cip_security event  ############################
    ###############################################################################################
    function process_cip_security_item(security_item: CIP_Security_Item): bool
        %{
            if ( ::cip_security )
            {
                zeek::BifEvent::enqueue_cip_security(connection()->zeek_analyzer(),
                                                     connection()->zeek_analyzer()->Conn(),
                                                     ${security_item.is_originator},
                                                     ${security_item.security_profile},
                                                     ${security_item.cip_security_state},
                                                     ${security_item.enip_security_state},
                                                     ${security_item.iana_port_state});
            }
            return true;
        %}

    ###############################################################################################
    ##########################  Process data for enip_capability event  ###########################
    ###############################################################################################
    function process_enip_capability_item(enip_item: ENIP_Capability_Item): bool
        %{
            if ( ::enip_capability )
            {
                zeek::BifEvent::enqueue_enip_capability(connection()->zeek_analyzer(),
                                                        connection()->zeek_analyzer()->Conn(),
                                                        ${enip_item.is_originator},
                                                        ${enip_item.enip_profile});
            }
            return true;
        %}

    ###############################################################################################
    ############################  Process data for enip_service event  ############################
    ###############################################################################################
    function process_service_item(service_item: Service_Item): bool
        %{
            if ( ::enip_service )
            {
                zeek::BifEvent::enqueue_enip_service(connection()->zeek_analyzer(),
                                                     connection()->zeek_analyzer()->Conn(),
                                                     ${service_item.is_originator},
                                                     ${service_item.protocol_version},
                                                     ${service_item.capability_flags},
                                                     to_stringval(${service_item.service_name}));
            }
            return true;
        %}

    ###############################################################################################
    #########################  Process data for connected_address event  ##########################
    ###############################################################################################
    function process_connected_address_item(address_item: Connected_Address_Item): bool
        %{
            if ( ::connected_address )
            {
                zeek::BifEvent::enqueue_connected_address(connection()->zeek_analyzer(),
                                                          connection()->zeek_analyzer()->Conn(),
                                                          ${address_item.is_originator},
                                                          ${address_item.connection_identifier});
            }
            return true;
        %}

    ###############################################################################################
    #########################  Process data for sequenced_address event  ##########################
    ###############################################################################################
    function process_sequenced_address_item(address_item: Sequenced_Address_Item): bool
        %{
            if ( ::sequenced_address )
            {
                zeek::BifEvent::enqueue_sequenced_address(connection()->zeek_analyzer(),
                                                          connection()->zeek_analyzer()->Conn(),
                                                          ${address_item.is_originator},
                                                          ${address_item.connection_identifier},
                                                          ${address_item.encap_sequence_number});
            }
            return true;
        %}

    ###############################################################################################
    ######################  Process data for unconnected_message_dtls event  ######################
    ###############################################################################################
    function process_unconnected_message_dtls(message: Unconnected_Message_DTLS): bool
        %{
            if ( ::unconnected_message_dtls )
            {
                zeek::BifEvent::enqueue_unconnected_message_dtls(connection()->zeek_analyzer(),
                                                                 connection()->zeek_analyzer()->Conn(),
                                                                 ${message.is_originator},
                                                                 ${message.unconn_message_type},
                                                                 ${message.transaction_number},
                                                                 ${message.status});
            }
            return true;
        %}

    ###############################################################################################
    ########################  Process data for socket_address_info event  #########################
    ###############################################################################################
    function process_socket_address_info(item: Socket_Address_Info_Item): bool
        %{
            if ( ::socket_address_info )
            {
                zeek::BifEvent::enqueue_socket_address_info(connection()->zeek_analyzer(),
                                                            connection()->zeek_analyzer()->Conn(),
                                                            ${item.is_originator},
                                                            ${item.sin_addr},
                                                            ${item.sin_port});
            }
            return true;
        %}

    ###############################################################################################
    #####################  Process data for get_attribute_all_response event  #####################
    ###############################################################################################
    function process_get_attribute_all_response(data: Get_Attributes_All_Response): bool
        %{
            if ( ::get_attribute_all_response )
            {
                zeek::BifEvent::enqueue_get_attribute_all_response(connection()->zeek_analyzer(),
                                                                   connection()->zeek_analyzer()->Conn(),
                                                                   ${data.is_originator},
                                                                   to_stringval(${data.attribute_data}));
            }
            return true;
        %}

    ###############################################################################################
    #####################  Process data for set_attribute_all_request event  ######################
    ###############################################################################################
    function process_set_attribute_all_request(data: Set_Attributes_All_Request): bool
        %{
            if ( ::set_attribute_all_request )
            {
                zeek::BifEvent::enqueue_set_attribute_all_request(connection()->zeek_analyzer(),
                                                                  connection()->zeek_analyzer()->Conn(),
                                                                  ${data.is_originator},
                                                                  to_stringval(${data.attribute_data}));
            }
            return true;
        %}

    ###############################################################################################
    #####################  Process data for get_attribute_list_request event  #####################
    ###############################################################################################
    function process_get_attribute_list_request(data: Get_Attribute_List_Request): bool
        %{
            if ( ::get_attribute_list_request )
            {

                const auto& attr_list = *${data.attribute_list};
                if (attr_list.empty() )
                {
                    return true;
                }

                string attribute_ids = zeek::util::fmt("%d", attr_list[0]);

                for(uint16 i=1; i<attr_list.size();i++)
                {
                    attribute_ids += zeek::util::fmt(",%d", attr_list[i]);
                }

                zeek::BifEvent::enqueue_get_attribute_list_request(connection()->zeek_analyzer(),
                                                                   connection()->zeek_analyzer()->Conn(),
                                                                   ${data.is_originator},
                                                                   ${data.attribute_count},
                                                                   zeek::make_intrusive<zeek::StringVal>(attribute_ids));
            }
            return true;
        %}

    ###############################################################################################
    ####################  Process data for get_attribute_list_response event  #####################
    ###############################################################################################
    function process_get_attribute_list_response(data: Get_Attribute_List_Response): bool
        %{
            if ( ::get_attribute_list_response )
            {
                zeek::BifEvent::enqueue_get_attribute_list_response(connection()->zeek_analyzer(),
                                                                    connection()->zeek_analyzer()->Conn(),
                                                                    ${data.is_originator},
                                                                    ${data.attribute_count},
                                                                    to_stringval(${data.attribute_data}));
            }
            return true;
        %}

    ###############################################################################################
    #####################  Process data for set_attribute_list_request event  #####################
    ###############################################################################################
    function process_set_attribute_list_request(data: Set_Attribute_List_Request): bool
        %{
            if ( ::set_attribute_list_request )
            {
                zeek::BifEvent::enqueue_set_attribute_list_request(connection()->zeek_analyzer(),
                                                                   connection()->zeek_analyzer()->Conn(),
                                                                   ${data.is_originator},
                                                                   ${data.attribute_count},
                                                                   to_stringval(${data.attribute_data}));
            }
            return true;
        %}

    ###############################################################################################
    ####################  Process data for set_attribute_list_response event  #####################
    ###############################################################################################
    function process_set_attribute_list_response(data: Set_Attribute_List_Response): bool
        %{
            if ( ::set_attribute_list_response )
            {
                zeek::BifEvent::enqueue_set_attribute_list_response(connection()->zeek_analyzer(),
                                                                    connection()->zeek_analyzer()->Conn(),
                                                                    ${data.is_originator},
                                                                    ${data.attribute_count},
                                                                    to_stringval(${data.attribute_data}));
            }
            return true;
        %}

    ###############################################################################################
    ######################  Process data for multiple_service_request event  ######################
    ###############################################################################################
    function process_multiple_service_request(data: Multiple_Service_Packet_Request): bool
        %{
            if ( ::cip_header )
            {
                uint32 service_packet_location;

                uint16 service_count = ${data.service_count};
                uint16 cip_sequence_count = ${data.cip_sequence_count};
                const_bytestring services = ${data.services};
                CIP_Request_Path request_path = parse_request_path(${data.request_path.request_path});

                struct Aggregated_Request {
                    uint8 service_code;
                    CIP_Request_Path request_path;
                    uint64 occurrence_count;
                };

                typedef std::tuple<uint8, uint32, uint32, uint32> Request_Key;
                std::map<Request_Key, size_t> seen_requests;
                std::vector<Aggregated_Request> unique_requests;

                // CIP Header event for multiple service packet
                zeek::BifEvent::enqueue_cip_header(connection()->zeek_analyzer(),
                                                   connection()->zeek_analyzer()->Conn(),
                                                   ${data.is_originator},
                                                   zeek::make_intrusive<zeek::StringVal>(${data.packet_correlation_id}),
                                                   ${data.cip_sequence_count},
                                                   MULTIPLE_SERVICE,
                                                   false,
                                                   UINT32_MAX,
                                                   UINT32_MAX,
                                                   request_path.class_id,
                                                   request_path.instance_id,
                                                   request_path.attribute_id,
                                                   1);

                // Build comma-separated list of service codes and generate CIP Header events for each
                string service_list = "";
                for(uint16 i=0; i < service_count;i++)
                {
                    if ( ! get_service_packet_location(${data.service_offsets[i]}, service_count,
                                                       services.length(), 1,
                                                       &service_packet_location) )
                        break;

                    uint32 service_end = services.length();
                    if ( i + 1 < service_count )
                    {
                        uint32 next_service_location;
                        if ( ! get_service_packet_location(${data.service_offsets[i + 1]}, service_count,
                                                           services.length(), 0,
                                                           &next_service_location) ||
                             next_service_location <= service_packet_location )
                            break;

                        service_end = next_service_location;
                    }

                    uint8 service_code = services[service_packet_location] & 0x7f;

                    // append to list
                    if(i == 0)
                        service_list = zeek::util::fmt("%d", service_code);
                    else
                        service_list += zeek::util::fmt(",%d", service_code);

                    request_path = parse_request_multiple_service_packet(services,
                                                                         service_packet_location + 1,
                                                                         service_end);
                    Request_Key key = std::make_tuple(service_code,
                                                      request_path.class_id,
                                                      request_path.instance_id,
                                                      request_path.attribute_id);
                    std::map<Request_Key, size_t>::iterator existing = seen_requests.find(key);

                    if ( existing == seen_requests.end() )
                    {
                        seen_requests[key] = unique_requests.size();
                        Aggregated_Request request = {service_code, request_path, 1};
                        unique_requests.push_back(request);
                    }
                    else
                        ++unique_requests[existing->second].occurrence_count;
                }

                // Enqueue one CIP header per unique inner service, preserving first-seen order.
                for ( std::vector<Aggregated_Request>::const_iterator it = unique_requests.begin();
                      it != unique_requests.end(); ++it )
                {
                    zeek::BifEvent::enqueue_cip_header(connection()->zeek_analyzer(),
                                                       connection()->zeek_analyzer()->Conn(),
                                                       ${data.is_originator},
                                                       zeek::make_intrusive<zeek::StringVal>(${data.packet_correlation_id}),
                                                       cip_sequence_count,
                                                       it->service_code,
                                                       false,
                                                       UINT32_MAX,
                                                       UINT32_MAX,
                                                       it->request_path.class_id,
                                                       it->request_path.instance_id,
                                                       it->request_path.attribute_id,
                                                       it->occurrence_count);
                }

                // Emit multiple_service_request event itself
                if ( ::multiple_service_request )
                {
                    zeek::BifEvent::enqueue_multiple_service_request(connection()->zeek_analyzer(),
                                                                      connection()->zeek_analyzer()->Conn(),
                                                                      ${data.is_originator},
                                                                      service_count,
                                                                      zeek::make_intrusive<zeek::StringVal>(service_list));
                }
            }

            return true;
        %}

    ###############################################################################################
    #####################  Process data for multiple_service_response event  ######################
    ###############################################################################################
    function process_multiple_service_response(data: Multiple_Service_Packet_Response): bool
        %{
            if ( ::cip_header )
            {
                CIP_Request_Path request_path;
                uint32 service_packet_location;
                
                uint16 service_count = ${data.service_count};
                uint16 cip_sequence_count = ${data.cip_sequence_count};
                const_bytestring services = ${data.services};

                struct Aggregated_Response {
                    uint8 service_code;
                    uint8 status;
                    uint64 occurrence_count;
                };

                typedef std::tuple<uint8, uint8> Response_Key;
                std::map<Response_Key, size_t> seen_responses;
                std::vector<Aggregated_Response> unique_responses;

                // CIP Header event for multiple service packet
                zeek::BifEvent::enqueue_cip_header(connection()->zeek_analyzer(),
                                                   connection()->zeek_analyzer()->Conn(),
                                                   ${data.is_originator},
                                                   zeek::make_intrusive<zeek::StringVal>(${data.packet_correlation_id}),
                                                   ${data.cip_sequence_count},
                                                   MULTIPLE_SERVICE,
                                                   true,
                                                   ${data.status},
                                                   get_unsigned(${data.status_extended}),
                                                   request_path.class_id,
                                                   request_path.instance_id,
                                                   request_path.attribute_id,
                                                   1);

                // Build comma-separated list of service codes and generate CIP Header events for each
                string service_list = "";
                for(uint16 i=0; i < service_count;i++)
                {
                    if ( ! get_service_packet_location(${data.service_offsets[i]}, service_count,
                                                       services.length(), 3,
                                                       &service_packet_location) )
                        break;

                    uint8 service_code = services[service_packet_location] & 0x7f;

                    // append to list
                    if(i == 0)
                        service_list = zeek::util::fmt("%d", service_code);
                    else
                        service_list += zeek::util::fmt(",%d", service_code);

                    uint8 status = services[service_packet_location + 2];
                    Response_Key key = std::make_tuple(service_code, status);
                    std::map<Response_Key, size_t>::iterator existing = seen_responses.find(key);

                    if ( existing == seen_responses.end() )
                    {
                        seen_responses[key] = unique_responses.size();
                        Aggregated_Response response = {service_code, status, 1};
                        unique_responses.push_back(response);
                    }
                    else
                        ++unique_responses[existing->second].occurrence_count;
                }

                // Enqueue one CIP header per unique inner service, preserving first-seen order.
                for ( std::vector<Aggregated_Response>::const_iterator it = unique_responses.begin();
                      it != unique_responses.end(); ++it )
                {
                    zeek::BifEvent::enqueue_cip_header(connection()->zeek_analyzer(),
                                                       connection()->zeek_analyzer()->Conn(),
                                                       ${data.is_originator},
                                                       zeek::make_intrusive<zeek::StringVal>(${data.packet_correlation_id}),
                                                       cip_sequence_count,
                                                       it->service_code,
                                                       true,
                                                       it->status,
                                                       UINT32_MAX,
                                                       request_path.class_id,
                                                       request_path.instance_id,
                                                       request_path.attribute_id,
                                                       it->occurrence_count);
                }

                // Emit multiple_service_response event itself
                if ( ::multiple_service_response )
                {
                    zeek::BifEvent::enqueue_multiple_service_response(connection()->zeek_analyzer(),
                                                                       connection()->zeek_analyzer()->Conn(),
                                                                       ${data.is_originator},
                                                                       service_count,
                                                                       zeek::make_intrusive<zeek::StringVal>(service_list));
                }
            }
            return true;
        %}

    ###############################################################################################
    ###################  Process data for get_attribute_single_response event  ####################
    ###############################################################################################
    function process_get_attribute_single_response(data: Get_Attribute_Single_Response): bool
        %{
            if ( ::get_attribute_single_response )
            {
                zeek::BifEvent::enqueue_get_attribute_single_response(connection()->zeek_analyzer(),
                                                                      connection()->zeek_analyzer()->Conn(),
                                                                      ${data.is_originator},
                                                                      to_stringval(${data.attribute_data}));
            }
            return true;
        %}

    ###############################################################################################
    ####################  Process data for set_attribute_single_request event  ####################
    ###############################################################################################
    function process_set_attribute_single_request(data: Set_Attribute_Single_Request): bool
        %{
            if ( ::set_attribute_single_request )
            {
                zeek::BifEvent::enqueue_set_attribute_single_request(connection()->zeek_analyzer(),
                                                                     connection()->zeek_analyzer()->Conn(),
                                                                     ${data.is_originator},
                                                                     to_stringval(${data.attribute_data}));
            }
            return true;
        %}
};
