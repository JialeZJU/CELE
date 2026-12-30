
pragma solidity ^0.8.24;












contract DocRegistry {
    struct Rec {
        uint64 version;
        bytes32 contentHash;       
        bytes32 recipientsRoot;    
    }

    address public admin;
    mapping(bytes32 => Rec) private _current;
    mapping(bytes32 => mapping(uint64 => Rec)) private _history;


    mapping(bytes32 => mapping(uint64 => string)) private _publisher;

    event Committed(bytes32 indexed docId, uint64 version,
                    bytes32 contentHash, bytes32 recipientsRoot);
    event PublisherBound(bytes32 indexed docId, uint64 version, string publisher);

    constructor() {
        admin = msg.sender;
    }



    function commit(bytes32 docId, uint64 version, bytes32 contentHash,
                    bytes32 recipientsRoot) external {
        require(msg.sender == admin, "not admin");
        require(version > _current[docId].version, "version must increase");
        _current[docId] = Rec(version, contentHash, recipientsRoot);
        _history[docId][version] = Rec(version, contentHash, recipientsRoot);
        emit Committed(docId, version, contentHash, recipientsRoot);
    }




    function bindPublisher(bytes32 docId, uint64 version, string calldata publisher)
        external
    {
        require(msg.sender == admin, "not admin");
        _publisher[docId][version] = publisher;
        emit PublisherBound(docId, version, publisher);
    }


    function current(bytes32 docId)
        external view returns (uint64 version, bytes32 contentHash,
                               bytes32 recipientsRoot)
    {
        Rec storage r = _current[docId];
        return (r.version, r.contentHash, r.recipientsRoot);
    }


    function version(bytes32 docId, uint64 v)
        external view returns (bool exists, bytes32 contentHash,
                               bytes32 recipientsRoot)
    {
        Rec storage r = _history[docId][v];
        exists = (r.version == v && v != 0);
        return (exists, r.contentHash, r.recipientsRoot);
    }




    function publisherOf(bytes32 docId, uint64 version)
        external view returns (string memory)
    {
        return _publisher[docId][version];
    }
}
